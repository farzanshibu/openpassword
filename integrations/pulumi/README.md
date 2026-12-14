# @openpassword/pulumi

`secret()`, `secrets()` and `environment()` read from [OpenPassword Connect](../../docs/connect.md) and return Pulumi
secrets. Not published to npm.

```sh
cd integrations/pulumi && npm install && npm run build && npm pack
cd /path/to/your/stack && npm install /path/to/openpassword/integrations/pulumi/openpassword-pulumi-0.1.0.tgz
```

```ts
import * as opw from "@openpassword/pulumi";

export const databaseUrl = pulumi.interpolate`postgres://app:${opw.secret("opw://Production/db/password")}@db/app`;
```

What ends up in state: [docs/automation-python.md](../../docs/automation-python.md#what-ends-up-in-state).
