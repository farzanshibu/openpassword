package org.openpassword.jenkins;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.openpassword.jenkins.WithOpenPasswordStepTest.addConnect;

import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import hudson.model.Result;
import java.util.List;
import jenkins.model.Jenkins;
import org.jenkinsci.plugins.plaincredentials.StringCredentials;
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition;
import org.jenkinsci.plugins.workflow.job.WorkflowJob;
import org.jenkinsci.plugins.workflow.job.WorkflowRun;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class CredentialsProviderTest {

    private JenkinsRule r;
    private MockConnect connect;

    @BeforeEach
    void setUp(JenkinsRule rule) throws Exception {
        r = rule;
        connect = new MockConnect();
        connect.secrets.put("opw://CI/database/password", WithOpenPasswordStepTest.DB);
        // "System" scope: Jenkins may use them, jobs may not
        addConnect("opw-system", CredentialsScope.SYSTEM, connect.url(), MockConnect.TOKEN);
        OpenPasswordCredentialReference db = new OpenPasswordCredentialReference("db-password", "opw://CI/database/password");
        db.setDescription("database");
        OpenPasswordConfiguration config = OpenPasswordConfiguration.get();
        config.setConnect("opw-system");
        config.setCredentials(List.of(db, new OpenPasswordCredentialReference("missing", "opw://CI/nope/password")));
    }

    @AfterEach
    void tearDown() {
        connect.close();
    }

    private WorkflowRun run(String script, Result expected) throws Exception {
        WorkflowJob p = r.createProject(WorkflowJob.class);
        p.setDefinition(new CpsFlowDefinition(script, true));
        return r.buildAndAssertStatus(expected, p);
    }

    @Test
    void aReferenceIsASecretTextCredential() throws Exception {
        WorkflowRun b = run("""
                node {
                  withCredentials([string(credentialsId: 'db-password', variable: 'DB_PASSWORD')]) {
                    sh 'echo "db=$DB_PASSWORD"; test "$DB_PASSWORD" = s3cr3t-Pa55word && echo values-match'
                  }
                }
                """, Result.SUCCESS);
        r.assertLogContains("db=****", b);
        r.assertLogContains("values-match", b);
        r.assertLogNotContains(WithOpenPasswordStepTest.DB, b);
        // nothing is asked of Connect until a build uses it
        assertThat(connect.requests, contains("POST /v1/secrets"));
    }

    @Test
    void anUnknownReferenceFailsTheBuild() throws Exception {
        WorkflowRun b = run("withCredentials([string(credentialsId: 'missing', variable: 'X')]) { echo 'the block ran' }", Result.FAILURE);
        r.assertLogContains("OpenPassword: missing: No item \"nope\" in vault \"CI\". (HTTP 404, not_found)", b);
        r.assertLogNotContains("the block ran", b);
    }

    @Test
    void jobsCantUseSystemScopedConnectCredentialsDirectly() throws Exception {
        WorkflowRun b = run("withOpenPassword(connect: 'opw-system', secrets: [[envVar: 'A', ref: 'opw://CI/database/password']]) { echo 'x' }", Result.FAILURE);
        r.assertLogContains("there are no \"OpenPassword Connect\" credentials with the ID \"opw-system\"", b);
        assertThat(connect.requests, is(empty()));
    }

    @Test
    void offeredOnlyToLookupsAsTheSystem() {
        List<StringCredentials> asSystem = CredentialsProvider.lookupCredentialsInItemGroup(StringCredentials.class, r.jenkins, hudson.security.ACL.SYSTEM2, List.of());
        assertThat(asSystem.stream().filter(c -> c instanceof OpenPasswordStringCredentials).map(StringCredentials::getId).toList(), contains("db-password", "missing"));
        List<StringCredentials> asAnonymous = CredentialsProvider.lookupCredentialsInItemGroup(StringCredentials.class, r.jenkins, Jenkins.ANONYMOUS2, List.of());
        assertThat(asAnonymous.stream().filter(c -> c instanceof OpenPasswordStringCredentials).toList(), is(empty()));
        assertThat(connect.requests, is(empty()));
    }

    @Test
    void globalConfigurationRoundTrip() throws Exception {
        r.configRoundtrip();
        OpenPasswordConfiguration config = OpenPasswordConfiguration.get();
        assertThat(config.getConnect(), is("opw-system"));
        assertThat(config.getCredentials().stream().map(c -> c.getId() + " " + c.getRef() + " " + c.getDescription()).toList(),
                contains("db-password opw://CI/database/password database", "missing opw://CI/nope/password "));
    }
}
