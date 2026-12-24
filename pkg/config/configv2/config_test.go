package configv2

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccessProxy_GetTokenExpiration(t *testing.T) {
	assert.Equal(t, 8*time.Hour, (&AccessProxy{}).GetTokenExpiration())
	assert.Equal(t, time.Hour, (&AccessProxy{TokenExpiration: &Duration{Duration: time.Hour}}).GetTokenExpiration())
}

func TestAuthorizationEngine_Setup(t *testing.T) {
	a := &AuthorizationEngine{}
	require.NoError(t, a.Setup([]*Role{}, []*RPCPermission{}))

	role, err := a.GetRole(SystemRole.Name)
	require.NoError(t, err)
	assert.True(t, role.System)
	assert.True(t, role.RPCMethodMatcher.Match("/proxy.rpc.Authority/SignRequest"))
	assert.Nil(t, SystemRole.RPCMethodMatcher, "Setup should not modify the global variable")
}
