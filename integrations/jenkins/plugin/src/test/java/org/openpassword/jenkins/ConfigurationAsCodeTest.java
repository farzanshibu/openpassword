package org.openpassword.jenkins;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.is;

import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import hudson.security.ACL;
import io.jenkins.plugins.casc.ConfigurationAsCode;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

/** The YAML shown in integrations/jenkins/README.md. */
@WithJenkins
class ConfigurationAsCodeTest {

    @Test
    void configuredFromYaml(JenkinsRule r) throws Exception {
        ConfigurationAsCode.get().configure(getClass().getResource("casc.yaml").toString());
        OpenPasswordConnectCredentials c = CredentialsMatchers.firstOrNull(
                CredentialsProvider.lookupCredentialsInItemGroup(OpenPasswordConnectCredentials.class, r.jenkins, ACL.SYSTEM2, List.of()),
                CredentialsMatchers.withId("openpassword-connect"));
        assertThat(c.getScope(), is(CredentialsScope.SYSTEM));
        assertThat(c.getUrl(), is("http://connect:8484"));
        assertThat(c.getToken().getPlainText(), is("opwc_from-casc"));
        assertThat(c.isAllowPlainHttp(), is(true));
        OpenPasswordConfiguration config = OpenPasswordConfiguration.get();
        assertThat(config.getConnect(), is("openpassword-connect"));
        assertThat(config.getCredentials().stream().map(x -> x.getId() + " " + x.getRef() + " " + x.getDescription()).toList(),
                contains("db-password opw://CI/database/password Production database", "npm-token opw://CI/npm/credential "));
    }
}
