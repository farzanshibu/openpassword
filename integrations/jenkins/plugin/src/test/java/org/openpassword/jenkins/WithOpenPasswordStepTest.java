package org.openpassword.jenkins;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;

import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import hudson.model.Result;
import hudson.util.FormValidation;
import hudson.util.Secret;
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition;
import org.jenkinsci.plugins.workflow.job.WorkflowJob;
import org.jenkinsci.plugins.workflow.job.WorkflowRun;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class WithOpenPasswordStepTest {

    static final String DB = "s3cr3t-Pa55word";
    static final String API = "tok-123456789";
    static final String KEY = "-----BEGIN TEST KEY-----\nfirst-line-of-key\nsecond-line-of-key\n-----END TEST KEY-----";

    private JenkinsRule r;
    private MockConnect connect;

    @BeforeEach
    void setUp(JenkinsRule rule) throws Exception {
        r = rule;
        connect = new MockConnect();
        connect.secrets.put("opw://CI/database/password", DB);
        connect.secrets.put("opw://CI/api/credential", API);
        connect.secrets.put("opw://CI/deploy key/private key", KEY);
    }

    @AfterEach
    void tearDown() {
        connect.close();
    }

    static void addConnect(String id, CredentialsScope scope, String url, String token) throws Exception {
        SystemCredentialsProvider.getInstance().getCredentials().add(new OpenPasswordConnectCredentialsImpl(scope, id, "test", url, Secret.fromString(token)));
        SystemCredentialsProvider.getInstance().save();
    }

    private WorkflowRun run(String script, Result expected) throws Exception {
        WorkflowJob p = r.createProject(WorkflowJob.class);
        p.setDefinition(new CpsFlowDefinition(script, true));
        return r.buildAndAssertStatus(expected, p);
    }

    @Test
    void setsTheVariablesOnlyInsideTheBlockAndMasksThem() throws Exception {
        addConnect("opw", CredentialsScope.GLOBAL, connect.url(), MockConnect.TOKEN);
        WorkflowRun b = run("""
                node {
                  withOpenPassword(connect: 'opw', secrets: [
                    [envVar: 'DB_PASSWORD', ref: 'opw://CI/database/password'],
                    [envVar: 'API_TOKEN', ref: 'opw://CI/api/credential'],
                    [envVar: 'DEPLOY_KEY', ref: 'opw://CI/deploy key/private key'],
                  ]) {
                    sh 'echo "db=$DB_PASSWORD api=$API_TOKEN"'
                    sh 'test "$DB_PASSWORD" = s3cr3t-Pa55word && test "$API_TOKEN" = tok-123456789 && echo values-match'
                    sh 'echo "$DEPLOY_KEY"'
                    echo "from groovy: ${env.DB_PASSWORD}"
                    sh "echo interpolated=${env.API_TOKEN}"
                  }
                  sh 'echo "after=[${DB_PASSWORD:-unset}]"'
                  echo "after in groovy: ${env.DB_PASSWORD}"
                }
                """, Result.SUCCESS);
        r.assertLogContains("OpenPassword: DB_PASSWORD, API_TOKEN, DEPLOY_KEY from " + connect.url(), b);
        r.assertLogContains("db=**** api=****", b);
        r.assertLogContains("values-match", b);
        r.assertLogContains("from groovy: ****", b);
        r.assertLogContains("interpolated=****", b);
        // Pipeline's warning about Groovy interpolation knows these variables are secret
        r.assertLogContains("Groovy String interpolation", b);
        r.assertLogContains("after=[unset]", b);
        r.assertLogContains("after in groovy: null", b);
        r.assertLogNotContains(DB, b);
        r.assertLogNotContains(API, b);
        // a multi-line value is masked line by line
        r.assertLogNotContains("first-line-of-key", b);
        r.assertLogNotContains("second-line-of-key", b);
        // one request for all of them
        assertThat(connect.requests, contains("POST /v1/secrets"));
    }

    @Test
    void aBadTokenFailsTheBuildBeforeTheBlock() throws Exception {
        addConnect("opw", CredentialsScope.GLOBAL, connect.url(), "opwc_revoked");
        WorkflowRun b = run("""
                withOpenPassword(connect: 'opw', secrets: [[envVar: 'DB_PASSWORD', ref: 'opw://CI/database/password']]) {
                  echo 'the block ran'
                }
                """, Result.FAILURE);
        r.assertLogContains("OpenPassword: Unknown or revoked access token. (HTTP 401, unauthorized) Check the access token in the credentials \"opw\"", b);
        r.assertLogNotContains("the block ran", b);
    }

    @Test
    void anUnknownReferenceFailsTheBuild() throws Exception {
        addConnect("opw", CredentialsScope.GLOBAL, connect.url(), MockConnect.TOKEN);
        WorkflowRun b = run("""
                withOpenPassword(connect: 'opw', secrets: [
                  [envVar: 'DB_PASSWORD', ref: 'opw://CI/database/password'],
                  [envVar: 'MISSING', ref: 'opw://CI/nope/password'],
                ]) {
                  echo 'the block ran'
                }
                """, Result.FAILURE);
        r.assertLogContains("OpenPassword: MISSING: No item \"nope\" in vault \"CI\". (HTTP 404, not_found)", b);
        r.assertLogNotContains("the block ran", b);
        r.assertLogNotContains(DB, b);
    }

    @Test
    void mistakesInTheStepAreReportedWithoutAskingConnect() throws Exception {
        addConnect("opw", CredentialsScope.GLOBAL, connect.url(), MockConnect.TOKEN);
        r.assertLogContains("there are no \"OpenPassword Connect\" credentials with the ID \"nope\"",
                run("withOpenPassword(connect: 'nope', secrets: [[envVar: 'A', ref: 'opw://CI/database/password']]) { echo 'x' }", Result.FAILURE));
        r.assertLogContains("\"1A\" isn't a valid environment variable name",
                run("withOpenPassword(connect: 'opw', secrets: [[envVar: '1A', ref: 'opw://CI/database/password']]) { echo 'x' }", Result.FAILURE));
        r.assertLogContains("A: References look like opw://vault/item/field.",
                run("withOpenPassword(connect: 'opw', secrets: [[envVar: 'A', ref: 'CI/database/password']]) { echo 'x' }", Result.FAILURE));
        r.assertLogContains("A is listed twice.",
                run("withOpenPassword(connect: 'opw', secrets: [[envVar: 'A', ref: 'opw://CI/a/b'], [envVar: 'A', ref: 'opw://CI/c/d']]) { echo 'x' }", Result.FAILURE));
        r.assertLogContains("list the secrets to load",
                run("withOpenPassword(connect: 'opw', secrets: []) { echo 'x' }", Result.FAILURE));
        assertThat(connect.requests, is(empty()));
    }

    @Test
    void aServiceAccountTokenIsNeverSent() throws Exception {
        addConnect("opw", CredentialsScope.GLOBAL, connect.url(), "opw_sa_not-for-jenkins");
        WorkflowRun b = run("withOpenPassword(connect: 'opw', secrets: [[envVar: 'A', ref: 'opw://CI/database/password']]) { echo 'x' }", Result.FAILURE);
        r.assertLogContains("That is a service account token", b);
        assertThat(connect.requests, is(empty()));
    }

    @Test
    void connectThatIsntRunningIsReported() throws Exception {
        String url = connect.url();
        connect.close();
        addConnect("opw", CredentialsScope.GLOBAL, url, MockConnect.TOKEN);
        WorkflowRun b = run("withOpenPassword(connect: 'opw', secrets: [[envVar: 'A', ref: 'opw://CI/database/password']]) { echo 'x' }", Result.FAILURE);
        r.assertLogContains("OpenPassword: Can't reach the Connect server at " + url, b);
    }

    @Test
    void testConnection() throws Exception {
        OpenPasswordConnectCredentialsImpl.DescriptorImpl d = r.jenkins.getDescriptorByType(OpenPasswordConnectCredentialsImpl.DescriptorImpl.class);
        FormValidation ok = d.doTestConnection(null, connect.url(), MockConnect.TOKEN, false);
        assertThat(ok.kind, is(FormValidation.Kind.OK));
        assertThat(ok.getMessage(), containsString("This token can use 1 vault: CI."));
        FormValidation bad = d.doTestConnection(null, connect.url(), "opwc_revoked", false);
        assertThat(bad.kind, is(FormValidation.Kind.ERROR));
        assertThat(bad.getMessage(), containsString("Unknown or revoked access token."));
        FormValidation plain = d.doTestConnection(null, "http://connect.example:8484", MockConnect.TOKEN, false);
        assertThat(plain.kind, is(FormValidation.Kind.ERROR));
        assertThat(plain.getMessage(), containsString("over plain HTTP"));
    }
}
