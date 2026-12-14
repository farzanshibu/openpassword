// Package e2e checks the chart and the operator on a real cluster. Run it with kind.sh.
package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	release = "opw"
	system  = "opw-system"
	team    = "team-a"
	other   = "team-b"
)

func run(env []string, stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if env != nil {
		cmd.Env = env
	}
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func transient(out string) bool {
	for _, m := range []string{"etcdserver: request timed out", "TLS handshake timeout", "connection refused", "ServiceUnavailable"} {
		if strings.Contains(out, m) {
			return true
		}
	}
	return false
}

type cluster struct{ t *testing.T }

func (c cluster) kubectl(args ...string) string {
	c.t.Helper()
	out, err := run(nil, "", "kubectl", args...)
	// a small cluster on a busy machine: the API server now and then gives up on etcd
	for i := 0; i < 5 && err != nil && transient(out); i++ {
		time.Sleep(3 * time.Second)
		out, err = run(nil, "", "kubectl", args...)
	}
	if err != nil {
		c.t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(out)
}

func (c cluster) apply(manifest string) (string, error) {
	return run(nil, manifest, "kubectl", "apply", "-f", "-")
}

func (c cluster) mustApply(manifest string) {
	c.t.Helper()
	out, err := c.apply(manifest)
	for i := 0; i < 5 && err != nil && transient(out); i++ {
		time.Sleep(3 * time.Second)
		out, err = c.apply(manifest)
	}
	if err != nil {
		c.t.Fatalf("apply: %v\n%s", err, out)
	}
}

// secret returns the decoded data, or nil when there is no such Secret.
func (c cluster) secret(ns, name string) map[string]string {
	c.t.Helper()
	out, err := run(nil, "", "kubectl", "-n", ns, "get", "secret", name, "-o", "json")
	if err != nil {
		if strings.Contains(out, "NotFound") {
			return nil
		}
		c.t.Fatal(out)
	}
	var s struct{ Data map[string]string }
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		c.t.Fatal(err)
	}
	data := map[string]string{}
	for k, v := range s.Data {
		b, _ := base64.StdEncoding.DecodeString(v)
		data[k] = string(b)
	}
	return data
}

func (c cluster) eventually(what string, ok func() bool) {
	c.t.Helper()
	for deadline := time.Now().Add(90 * time.Second); !ok(); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			c.t.Fatalf("timed out waiting for %s\n%s\n%s", what, c.kubectl("get", "opws", "-A"), c.kubectl("-n", system, "logs", "deploy/"+release+"-openpassword-operator", "--tail=40"))
		}
	}
}

func (c cluster) reason(ns, name string) string {
	return c.kubectl("-n", ns, "get", "opws", name, "-o", `jsonpath={.status.conditions[?(@.type=="Ready")].reason}`)
}

func resource(ns, name, token, spec string) string {
	return fmt.Sprintf(`
apiVersion: openpassword.local/v1alpha1
kind: OpenPasswordSecret
metadata: { name: %s, namespace: %s }
spec:
  tokenSecretRef: { name: %s }
  refreshInterval: 10s
%s
`, name, ns, token, spec)
}

func TestCluster(t *testing.T) {
	name := os.Getenv("OPW_E2E_CLUSTER")
	if name == "" {
		t.Skip("run through e2e/kind.sh")
	}
	c := cluster{t}
	// never anything but the throwaway cluster
	if got := c.kubectl("config", "current-context"); got != "kind-"+name {
		t.Fatalf("the context is %q", got)
	}
	chart, err := filepath.Abs("../chart/openpassword")
	if err != nil {
		t.Fatal(err)
	}
	rw, ro, ops, sa := os.Getenv("OPENPASSWORD_CONNECT_TOKEN"), os.Getenv("OPW_E2E_TOKEN_RO"), os.Getenv("OPW_E2E_TOKEN_OPS"), os.Getenv("OPW_E2E_SERVICE_ACCOUNT_TOKEN")
	sensitive := []string{"sk_live_e2e_0123456789", "rotated-api-key-1", "db-pass-e2e-xyz", "ops-cred-e2e-abc", rw, ro, ops, sa}

	for _, ns := range []string{system, team, other} {
		c.mustApply("apiVersion: v1\nkind: Namespace\nmetadata: { name: " + ns + " }\n")
	}
	c.kubectl("-n", system, "create", "secret", "generic", "opw-service-account", "--from-literal=token="+sa)
	c.kubectl("-n", system, "create", "secret", "generic", "opw-connect-json", "--from-file=connect.json="+os.Getenv("OPW_E2E_CONNECT_JSON"))
	for _, ns := range []string{team, other} {
		c.kubectl("-n", ns, "create", "secret", "generic", "opw-token", "--from-literal=token="+ro)
	}
	c.kubectl("-n", team, "create", "secret", "generic", "ops-token", "--from-literal=token="+ops)

	helm := func(args ...string) {
		t.Helper()
		base := []string{"upgrade", "--install", release, chart, "-n", system, "--wait", "--timeout", "4m",
			"--set", "connect.image.tag=e2e", "--set", "connect.image.pullPolicy=Never",
			"--set", "operator.image.tag=e2e", "--set", "operator.image.pullPolicy=Never",
			"--set", "connect.serviceAccount.existingSecret=opw-service-account",
			"--set", "connect.openPasswordServer=" + os.Getenv("OPW_E2E_SERVER_FROM_CLUSTER"),
			"--set", "connect.cacheTTL=0s",
			"--set", "operator.watchNamespaces={" + team + "}",
		}
		if out, err := run(nil, "", "helm", append(base, args...)...); err != nil {
			t.Fatalf("helm: %v\n%s\n%s\n%s", err, out, c.kubectl("-n", system, "describe", "pods"), c.kubectl("-n", system, "logs", "deploy/"+release+"-openpassword-connect", "--tail=40"))
		}
	}
	helm("--set", "connect.tokens.existingSecret=opw-connect-json")

	// ── the three sources ──
	c.mustApply(resource(team, "app-env", "opw-token", "  environment: { name: Production, vault: Eng }"))
	c.mustApply(resource(team, "app-db", "opw-token", "  item: { name: Database, vault: Eng }"))
	c.mustApply(resource(team, "app-refs", "opw-token", `  data:
    - { key: PGPASSWORD, ref: "opw://Eng/Database/password" }
    - { key: DEPLOY, ref: "opw://Ops/Deploy key/credential" }
  target: { name: kept, deletionPolicy: Retain, labels: { app: demo } }`))
	c.eventually("the three Secrets", func() bool {
		return c.secret(team, "app-env") != nil && c.secret(team, "app-db") != nil && c.secret(team, "kept") != nil
	})
	env := c.secret(team, "app-env")
	if env["API_KEY"] != "sk_live_e2e_0123456789" || env["LOG_LEVEL"] != "info" || env["PRIVATE_KEY"] != "line one\nline two\n" || len(env) != 3 {
		t.Fatal("wrong environment Secret")
	}
	db := c.secret(team, "app-db")
	if db["username"] != "app" || db["password"] != "db-pass-e2e-xyz" || db["Server.port"] != "5432" {
		t.Fatal("wrong item Secret")
	}
	if k := c.secret(team, "kept"); k["PGPASSWORD"] != "db-pass-e2e-xyz" || k["DEPLOY"] != "ops-cred-e2e-abc" {
		t.Fatal("wrong references Secret")
	}
	c.eventually("the Ready condition", func() bool { return c.reason(team, "app-env") == "Synced" })
	if got := c.kubectl("-n", team, "get", "secret", "app-env", "-o", "jsonpath={.metadata.ownerReferences[0].name}"); got != "app-env" {
		t.Fatalf("owner %q", got)
	}

	// ── what the API server refuses ──
	for _, bad := range []string{
		"  environment: { name: a }\n  item: { name: b }",
		"",
		"  environment: { name: a }\n  target: { type: kubernetes.io/service-account-token }",
		"  data: [{ key: 'a/b', ref: 'opw://a/b/c' }]",
	} {
		if out, err := c.apply(resource(team, "bad", "opw-token", bad)); err == nil {
			t.Errorf("accepted %q: %s", bad, out)
		}
	}
	if out, err := c.apply(strings.Replace(resource(team, "bad", "opw-token", "  environment: { name: a }"), "10s", "1s", 1)); err == nil {
		t.Errorf("accepted a 1s interval: %s", out)
	}

	// ── a Secret that isn't the operator's ──
	c.kubectl("-n", team, "create", "secret", "generic", "mine", "--from-literal=keep=me")
	c.mustApply(resource(team, "takeover", "opw-token", "  environment: { name: Production }\n  target: { name: mine }"))
	c.eventually("the conflict", func() bool { return c.reason(team, "takeover") == "Conflict" })
	if m := c.secret(team, "mine"); m["keep"] != "me" || len(m) != 1 {
		t.Fatal("a foreign Secret was changed")
	}

	// ── a token limited to another vault ──
	c.mustApply(resource(team, "wrong-vault", "ops-token", "  environment: { name: Production, vault: Eng }"))
	c.eventually("the refusal", func() bool { return c.reason(team, "wrong-vault") == "Forbidden" })
	if c.secret(team, "wrong-vault") != nil {
		t.Fatal("a Secret was written")
	}

	// ── changes in OpenPassword, and to the Secret ──
	var ownerEnv map[string]string
	var cli []string
	if json.Unmarshal([]byte(os.Getenv("OPW_E2E_OWNER_ENV")), &ownerEnv) != nil || json.Unmarshal([]byte(os.Getenv("OPW_E2E_CLI")), &cli) != nil {
		t.Fatal("owner environment")
	}
	var envList []string
	for k, v := range ownerEnv {
		envList = append(envList, k+"="+v)
	}
	if out, err := run(envList, "", cli[0], append(cli[1:], "environment", "set", "Production", "API_KEY=rotated-api-key-1")...); err != nil {
		t.Fatal(out)
	}
	c.eventually("the rotated value", func() bool { return c.secret(team, "app-env")["API_KEY"] == "rotated-api-key-1" })
	c.kubectl("-n", team, "delete", "secret", "app-db")
	c.eventually("the deleted Secret to come back", func() bool { return c.secret(team, "app-db") != nil })

	// ── deletion ──
	c.kubectl("-n", team, "delete", "opws", "app-env", "app-refs")
	c.eventually("garbage collection", func() bool { return c.secret(team, "app-env") == nil })
	if c.secret(team, "kept") == nil {
		t.Fatal("Retain: the Secret is gone")
	}
	c.mustApply(resource(team, "app-refs", "opw-token", "  data: [{ key: ONLY, ref: 'opw://Eng/Database/username' }]\n  target: { name: kept, deletionPolicy: Retain }"))
	c.eventually("the kept Secret to be taken up again", func() bool { return c.secret(team, "kept")["ONLY"] == "app" })

	// ── rights ──
	c.mustApply(resource(other, "unwatched", "opw-token", "  environment: { name: Production }"))
	who := "--as=system:serviceaccount:" + system + ":" + release + "-openpassword-operator"
	canI := func(verb, what, ns string) string {
		out, _ := run(nil, "", "kubectl", "auth", "can-i", verb, what, "-n", ns, who)
		return strings.TrimSpace(out)
	}
	for _, x := range []struct{ verb, ns, want string }{
		{"get", team, "yes"}, {"create", team, "yes"}, {"list", team, "no"}, {"watch", team, "no"}, {"get", other, "no"}, {"get", system, "no"},
	} {
		if got := canI(x.verb, "secrets", x.ns); got != x.want {
			t.Errorf("can-i %s secrets in %s: %s", x.verb, x.ns, got)
		}
	}
	if c.kubectl("-n", other, "get", "opws", "unwatched", "-o", "jsonpath={.status}") != "" || c.secret(other, "unwatched") != nil {
		t.Error("a namespace that isn't watched was synced")
	}

	// ── only the operator reaches Connect ──
	probe := func(labels string) string {
		t.Helper()
		pod := "probe-" + fmt.Sprint(time.Now().UnixNano())
		js := `fetch("http://` + release + `-openpassword-connect:8484/v1/health",{signal:AbortSignal.timeout(5000)}).then(()=>console.log("REACHED"),()=>console.log("BLOCKED"))`
		c.kubectl("-n", system, "run", pod, "--image=openpassword-cli:e2e", "--image-pull-policy=Never", "--restart=Never", "--labels="+labels, "--command", "--", "node", "-e", "setTimeout(()=>"+js+",3000)")
		var out string
		c.eventually("the probe", func() bool {
			out, _ = run(nil, "", "kubectl", "-n", system, "logs", pod)
			return strings.Contains(out, "REACHED") || strings.Contains(out, "BLOCKED")
		})
		return strings.TrimSpace(out)
	}
	if got := probe("app=stranger"); got != "BLOCKED" {
		t.Errorf("a pod of no interest: %s", got)
	}
	if got := probe("app.kubernetes.io/name=openpassword,app.kubernetes.io/instance=" + release + ",app.kubernetes.io/component=operator"); got != "REACHED" {
		t.Errorf("an operator-labelled pod: %s", got)
	}

	logs := func() {
		t.Helper()
		for _, d := range []string{"operator", "connect"} {
			out := c.kubectl("-n", system, "logs", "deploy/"+release+"-openpassword-"+d)
			for _, s := range sensitive {
				if strings.Contains(out, s) {
					t.Errorf("the %s log holds a secret (%s…)", d, s[:4])
				}
			}
		}
		status := c.kubectl("get", "opws", "-A", "-o", "json")
		for _, s := range sensitive {
			if strings.Contains(status, s) {
				t.Errorf("a resource holds a secret (%s…)", s[:4])
			}
		}
	}
	logs()

	// ── tokens kept on a volume, made in the pod ──
	helm("--set", "connect.tokens.existingSecret=")
	token := c.kubectl("-n", system, "exec", "deploy/"+release+"-openpassword-connect", "--",
		"node", "/usr/local/lib/opw/opw.mjs", "connect", "token", "create", "--name", "in-pod", "--vault", "Eng")
	lines := strings.Split(token, "\n")
	token = ""
	for _, l := range lines {
		if strings.HasPrefix(l, "opwc_") {
			token = strings.TrimSpace(l)
		}
	}
	if token == "" {
		t.Fatal("no token from kubectl exec")
	}
	sensitive = append(sensitive, token)
	c.eventually("the old token to stop working", func() bool { return c.reason(team, "app-db") == "Unauthorized" })
	if c.secret(team, "app-db") == nil {
		t.Fatal("the last Secret must stay")
	}
	c.mustApply(fmt.Sprintf("apiVersion: v1\nkind: Secret\nmetadata: { name: opw-token, namespace: %s }\nstringData: { token: %s }\n", team, token))
	c.eventually("sync with the new token", func() bool { return c.reason(team, "app-db") == "Synced" })
	logs()

	// ── uninstall keeps the resources' definition and, with it, the Secrets ──
	if out, err := run(nil, "", "helm", "uninstall", release, "-n", system, "--wait"); err != nil {
		t.Fatal(out)
	}
	if c.secret(team, "app-db") == nil {
		t.Fatal("uninstalling removed a synced Secret")
	}
}
