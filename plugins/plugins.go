package plugins

import (
	"github.com/open-policy-agent/opa/v1/runtime"
	authzed "github.com/umbrellaassociates/opa-spicedb/plugins/spicedb"
)

func Register() {
	runtime.RegisterPlugin(authzed.PluginName, authzed.Factory{})
}
