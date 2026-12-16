package org.openpassword.jenkins;

import static org.openpassword.jenkins.WithOpenPasswordStepTest.addConnect;

import com.cloudbees.plugins.credentials.CredentialsScope;
import hudson.model.FreeStyleBuild;
import hudson.model.FreeStyleProject;
import hudson.model.Result;
import hudson.tasks.Shell;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class FreestyleTest {

    private JenkinsRule r;
    private MockConnect connect;

    @BeforeEach
    void setUp(JenkinsRule rule) throws Exception {
        r = rule;
        connect = new MockConnect();
        connect.secrets.put("opw://CI/database/password", WithOpenPasswordStepTest.DB);
    }

    @AfterEach
    void tearDown() {
        connect.close();
    }

    private FreeStyleProject project() throws Exception {
        FreeStyleProject p = r.createFreeStyleProject();
        p.getBuildWrappersList().add(new OpenPasswordBuildWrapper("opw", List.of(new OpenPasswordSecret("DB_PASSWORD", "opw://CI/database/password"))));
        p.getBuildersList().add(new Shell("echo \"db=$DB_PASSWORD\"\ntest \"$DB_PASSWORD\" = " + WithOpenPasswordStepTest.DB + " && echo values-match"));
        return p;
    }

    @Test
    void setsAndMasksTheVariables() throws Exception {
        addConnect("opw", CredentialsScope.GLOBAL, connect.url(), MockConnect.TOKEN);
        FreeStyleBuild b = r.buildAndAssertSuccess(project());
        r.assertLogContains("db=****", b);
        r.assertLogContains("values-match", b);
        r.assertLogNotContains(WithOpenPasswordStepTest.DB, b);
    }

    @Test
    void aBadTokenFailsTheBuild() throws Exception {
        addConnect("opw", CredentialsScope.GLOBAL, connect.url(), "opwc_revoked");
        FreeStyleBuild b = r.buildAndAssertStatus(Result.FAILURE, project());
        r.assertLogContains("OpenPassword: Unknown or revoked access token. (HTTP 401, unauthorized)", b);
        r.assertLogNotContains("db=", b);
    }

    @Test
    void configurationRoundTrip() throws Exception {
        addConnect("opw", CredentialsScope.GLOBAL, connect.url(), MockConnect.TOKEN);
        FreeStyleProject p = project();
        OpenPasswordBuildWrapper before = p.getBuildWrappersList().get(OpenPasswordBuildWrapper.class);
        r.configRoundtrip(p);
        r.assertEqualDataBoundBeans(before, p.getBuildWrappersList().get(OpenPasswordBuildWrapper.class));
    }
}
