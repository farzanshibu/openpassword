// Command terraform-provider-openpassword is the Terraform and OpenTofu provider for OpenPassword Connect
// (see docs/infrastructure.md). It is not published to any registry.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/farzanshibu/openpassword/integrations/terraform-provider/internal/provider"
)

var version = "0.1.0"

// Address is what configurations name as the provider's source. The host deliberately isn't a public
// registry, so `terraform init` can never download a stranger's provider under this name.
const Address = "openpassword.local/openpassword/openpassword"

func main() {
	debug := flag.Bool("debug", false, "run under a debugger")
	flag.Parse()
	if err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{Address: Address, Debug: *debug}); err != nil {
		log.Fatal(err)
	}
}
