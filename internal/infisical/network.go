package infisical

import (
	"context"
	"net/url"
	"time"
)

// Gateway connects Infisical to private networks. It is healthy while its
// heartbeats arrive within HeartbeatTTL (+30s), the same rule as the web app.
type Gateway struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	RelayID         string    `json:"relayId"`
	DirectAddress   string    `json:"directAddress"`
	Heartbeat       time.Time `json:"heartbeat"`
	DirectHeartbeat time.Time `json:"directHeartbeat"`
	HeartbeatTTL    int       `json:"heartbeatTTL"` // seconds
	CLIVersion      string    `json:"cliVersion"`
	Identity        *Named    `json:"identity"`
	ResourceCount   int       `json:"connectedResourcesCount"`
	CreatedAt       time.Time `json:"createdAt"`
}

// GatewayHeartbeatBuffer is the grace period on top of HeartbeatTTL.
const GatewayHeartbeatBuffer = 30 * time.Second

// LastSeen is the most recent heartbeat over any transport.
func (g Gateway) LastSeen() time.Time {
	if g.DirectHeartbeat.After(g.Heartbeat) {
		return g.DirectHeartbeat
	}
	return g.Heartbeat
}

// Registered reports whether the gateway ever connected.
func (g Gateway) Registered() bool {
	return !g.LastSeen().IsZero() || g.HeartbeatTTL != 0 || g.DirectAddress != "" || g.RelayID != ""
}

// Healthy reports whether a configured transport has a fresh heartbeat.
func (g Gateway) Healthy(now time.Time) bool {
	if g.HeartbeatTTL <= 0 {
		return false
	}
	fresh := func(t time.Time) bool {
		return !t.IsZero() && t.Add(time.Duration(g.HeartbeatTTL)*time.Second+GatewayHeartbeatBuffer).After(now)
	}
	return (g.DirectAddress != "" && fresh(g.DirectHeartbeat)) || (g.RelayID != "" && fresh(g.Heartbeat))
}

// Relay forwards gateway traffic. Healthy if seen within the last hour.
type Relay struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Host      string    `json:"host"`
	Heartbeat time.Time `json:"heartbeat"`
	CreatedAt time.Time `json:"createdAt"`
}

// Healthy follows the web app: a heartbeat within the last hour.
func (r Relay) Healthy(now time.Time) bool {
	return !r.Heartbeat.IsZero() && now.Sub(r.Heartbeat) < time.Hour
}

// AppConnection holds credentials for an external service. infi9 never
// decodes the credentials field.
type AppConnection struct {
	ID                           string `json:"id"`
	Name                         string `json:"name"`
	Description                  string `json:"description"`
	App                          string `json:"app"`
	Method                       string `json:"method"`
	GatewayID                    string `json:"gatewayId"`
	IsPlatformManagedCredentials bool   `json:"isPlatformManagedCredentials"`
	IsAutoRotationEnabled        bool   `json:"isAutoRotationEnabled"`
	Project                      *Named `json:"project"`
	Rotation                     *struct {
		RotationStatus      string    `json:"rotationStatus"`
		LastRotationMessage string    `json:"lastRotationMessage"`
		NextRotationAt      time.Time `json:"nextRotationAt"`
	} `json:"rotation"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// ListGateways implements API.
func (c *Client) ListGateways(ctx context.Context) ([]Gateway, error) {
	var out []Gateway
	err := c.get(ctx, "/api/v2/gateways", nil, &out)
	return out, err
}

// ListRelays implements API.
func (c *Client) ListRelays(ctx context.Context) ([]Relay, error) {
	var out []Relay
	err := c.get(ctx, "/api/v1/relays", nil, &out)
	return out, err
}

// ListAppConnections implements API (organization-wide).
func (c *Client) ListAppConnections(ctx context.Context) ([]AppConnection, error) {
	var r struct {
		AppConnections []AppConnection `json:"appConnections"`
	}
	err := c.get(ctx, "/api/v1/app-connections", url.Values{}, &r)
	return r.AppConnections, err
}
