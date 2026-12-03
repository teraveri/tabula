package tabula

import (
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jandigitrust/tabula/profile"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/spf13/viper"
	"github.com/veraison/services/auth"
	coservapi "github.com/veraison/services/coserv/api"
	"github.com/veraison/services/proto"
	provisioningapi "github.com/veraison/services/provisioning/api"
	"go.uber.org/zap"
)

const principalKey = "tabula-principal"
const SignedMediaType = "application/rim+cose; profile=\"" + profile.ID + "\""

type authorizer struct{ e *Engine }

func (a *authorizer) Init(*viper.Viper, *zap.SugaredLogger) error { return nil }
func (a *authorizer) Close() error                                { return nil }
func (a *authorizer) GetGinHandler(role string) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if role != auth.ProvisionerRole || !strings.HasPrefix(header, "Bearer ") || len(header) > 32768 {
			c.AbortWithStatusJSON(401, gin.H{"kind": "unauthenticated"})
			return
		}
		token, err := jwt.Parse([]byte(strings.TrimPrefix(header, "Bearer ")), jwt.WithKeySet(a.e.jwks), jwt.WithValidate(true), jwt.WithIssuer(a.e.cfg.Issuer), jwt.WithAudience(a.e.cfg.Audience))
		if err != nil || token.Subject() == "" || token.Expiration().IsZero() || !token.Expiration().After(time.Now()) {
			c.AbortWithStatusJSON(401, gin.H{"kind": "unauthenticated"})
			return
		}
		for _, p := range a.e.cfg.Principals {
			if p.Subject == token.Subject() {
				c.Set(principalKey, p)
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(403, gin.H{"kind": "unauthorized_principal"})
	}
}
func principal(c *gin.Context) Principal {
	v, _ := c.Get(principalKey)
	p, _ := v.(Principal)
	return p
}

type provisioner struct {
	e *Engine
	p Principal
}

func (p provisioner) GetVTSState() (*proto.ServiceState, error) {
	return &proto.ServiceState{ServerVersion: "tabula/0.1.0"}, nil
}
func (p provisioner) IsSupportedMediaType(mt string) (bool, error) { return mt == SignedMediaType, nil }
func (p provisioner) SupportedMediaTypes() ([]string, error)       { return []string{SignedMediaType}, nil }
func (p provisioner) SubmitEndorsements(_ string, data []byte, _ string) error {
	return p.e.Submit(p.p, data)
}
func (p provisioner) SetEndorsementsState(_ string, data []byte, state bool) error {
	return p.e.SetActive(p.p, data, state)
}

type provisioningHandler struct{ e *Engine }

func (h provisioningHandler) handler(c *gin.Context) provisioningapi.IHandler {
	return provisioningapi.NewHandler(provisioner{h.e, principal(c)}, zap.NewNop().Sugar(), "0s", MaxArtifact)
}
func (h provisioningHandler) Submit(c *gin.Context) { h.handler(c).Submit(c) }
func (h provisioningHandler) SetActive(active bool) gin.HandlerFunc {
	return func(c *gin.Context) { h.handler(c).SetActive(active)(c) }
}
func (h provisioningHandler) GetWellKnownProvisioningInfo(c *gin.Context) {
	h.handler(c).GetWellKnownProvisioningInfo(c)
}

type distributor struct{ e *Engine }

func (d distributor) SupportedMediaTypes() ([]string, error) {
	return []string{"application/coserv+cbor"}, nil
}
func (d distributor) GetPublicKey() (*proto.PublicKey, error) { return nil, nil }
func (d distributor) GetEndorsements(_ string, q, mt string) ([]byte, error) {
	base, parameters, err := mime.ParseMediaType(mt)
	if err != nil || base != "application/coserv+cbor" || parameters["profile"] != profile.ID {
		return nil, ErrMaterial
	}
	return d.e.Query(q)
}

// Handler uses actual upstream routing, discovery, provisioning-session and
// CoSERV handlers. Authentication is checked before the provisioning adapter;
// admission/activation authorization remains in Engine for non-HTTP callers too.
func (e *Engine) Handler() http.Handler {
	a := &authorizer{e}
	provisioning := provisioningapi.NewRouter(provisioningHandler{e}, a)
	distribution := coservapi.NewRouter(coservapi.NewHandler(distributor{e}, zap.NewNop().Sugar(), "0s"))
	mux := http.NewServeMux()
	mux.Handle("/endorsement-provisioning/", provisioning)
	mux.Handle("/.well-known/veraison/provisioning", provisioning)
	mux.Handle("/endorsement-distribution/", distribution)
	mux.Handle("/.well-known/coserv-configuration", distribution)
	management := gin.New()
	management.Use(a.GetGinHandler(auth.ProvisionerRole))
	management.GET("/identity", func(c *gin.Context) {
		p := principal(c)
		c.JSON(200, gin.H{"subject": p.Subject, "namespaces": p.Namespaces, "publishers": p.Publishers, "actions": p.Actions})
	})
	management.GET("/publications/:digest", func(c *gin.Context) {
		r, err := e.Receipt(principal(c), c.Param("digest"))
		if err != nil {
			code := 404
			if errors.Is(err, ErrDenied) {
				code = 403
			}
			c.JSON(code, gin.H{"kind": "publication_unavailable"})
			return
		}
		c.JSON(200, r)
	})
	mux.Handle("/identity", management)
	mux.Handle("/publications/", management)
	slots := make(chan struct{}, 32)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(r.RequestURI) > 96*1024 {
			http.Error(w, "request target too large", 414)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "service busy", 503)
			return
		}
		defer func() {
			if recover() != nil {
				http.Error(w, "service failure", 500)
			}
		}()
		mux.ServeHTTP(w, r)
	})
}
