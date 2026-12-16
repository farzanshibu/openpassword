package org.openpassword.jenkins;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.openpassword.jenkins.WithOpenPasswordStepTest.addConnect;

import com.cloudbees.plugins.credentials.CredentialsScope;
import hudson.model.Result;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import jenkins.scm.impl.mock.MockSCMController;
import jenkins.scm.impl.mock.MockSCMDiscoverBranches;
import jenkins.scm.impl.mock.MockSCMSource;
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition;
import org.jenkinsci.plugins.workflow.job.WorkflowJob;
import org.jenkinsci.plugins.workflow.job.WorkflowRun;
import org.jenkinsci.plugins.workflow.libs.GlobalLibraries;
import org.jenkinsci.plugins.workflow.libs.LibraryConfiguration;
import org.jenkinsci.plugins.workflow.libs.SCMSourceRetriever;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

/**
 * The shared library in integrations/jenkins/vars defines a global variable with the same name as the plugin's step,
 * and a global variable wins. It hands calls with {@code connect:} to the step.
 */
@WithJenkins
class SharedLibraryTest {

    @Test
    void theLibraryHandsConnectCallsToThePluginStep(JenkinsRule r) throws Exception {
        try (MockConnect connect = new MockConnect(); MockSCMController scm = MockSCMController.create()) {
            connect.secrets.put("opw://CI/database/password", WithOpenPasswordStepTest.DB);
            addConnect("opw", CredentialsScope.GLOBAL, connect.url(), MockConnect.TOKEN);
            // the library as it is in this repository (Maven runs the tests in integrations/jenkins/plugin)
            Path var = Path.of("..", "vars", "withOpenPassword.groovy");
            assertTrue(Files.isRegularFile(var), "No " + var.toAbsolutePath() + ": build from a checkout (in Docker, mount integrations/jenkins, not only plugin/)");
            scm.createRepository("openpassword");
            scm.addFile("openpassword", "master", "library", "vars/withOpenPassword.groovy", Files.readAllBytes(var));
            LibraryConfiguration lib = new LibraryConfiguration("openpassword", new SCMSourceRetriever(new MockSCMSource(scm, "openpassword", new MockSCMDiscoverBranches())));
            lib.setDefaultVersion("master");
            GlobalLibraries.get().setLibraries(List.of(lib));

            WorkflowJob p = r.createProject(WorkflowJob.class);
            p.setDefinition(new CpsFlowDefinition("""
                    @Library('openpassword') _
                    node {
                      withOpenPassword(connect: 'opw', secrets: [[envVar: 'DB_PASSWORD', ref: 'opw://CI/database/password']]) {
                        sh 'echo "db=$DB_PASSWORD"; test "$DB_PASSWORD" = s3cr3t-Pa55word && echo values-match'
                      }
                    }
                    """, true));
            WorkflowRun b = r.buildAndAssertSuccess(p);
            r.assertLogContains("db=****", b);
            r.assertLogContains("values-match", b);
            r.assertLogNotContains(WithOpenPasswordStepTest.DB, b);

            // without connect: it is still the library's own step
            p.setDefinition(new CpsFlowDefinition("@Library('openpassword') _\nwithOpenPassword(downloadBaseUrl: '') { echo 'x' }", true));
            r.assertLogContains("withOpenPassword: credentialsId is required (or connect:, with the OpenPassword plugin)", r.buildAndAssertStatus(Result.FAILURE, p));
        }
    }
}
