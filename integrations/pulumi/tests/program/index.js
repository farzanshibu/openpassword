const pulumi = require("@pulumi/pulumi");
const opw = require("../../dist");

/** A resource that takes a secret, to see how it's stored in the state. */
class Consumer extends pulumi.dynamic.Resource {
  constructor(name, props) {
    super({ create: async (inputs) => ({ id: "1", outs: { length: inputs.password.length, password: inputs.password } }) }, name, { password: props.password, length: undefined }, { additionalSecretOutputs: ["password"] });
  }
}

const password = opw.secret("opw://Automation/db/password");
const env = opw.environment("Production", { vault: "Automation" });
new Consumer("consumer", { password });

exports.password = password;
exports.url = pulumi.interpolate`postgres://app:${password}@db`;
exports.many = opw.secrets({ KEY: "opw://Automation/Production/API_KEY" });
exports.env = env;
