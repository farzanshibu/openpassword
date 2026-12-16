package org.openpassword.jenkins;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import hudson.util.Secret;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

/** The rules the Go and Python clients follow too. (Jenkins is needed for {@link Secret}.) */
@WithJenkins
class ConnectClientTest {

    @Test
    void plainHttpOnlyToLoopbackUnlessAllowed(JenkinsRule r) {
        for (String ok : List.of("http://127.0.0.1:8484", "http://localhost:8484/", "http://[::1]:8484", "https://connect.example.com", "https://proxy.example/connect")) {
            assertDoesNotThrow(() -> ConnectClient.parseUrl(ok, false), ok);
        }
        ConnectClient.Failure e = assertThrows(ConnectClient.Failure.class, () -> ConnectClient.parseUrl("http://connect:8484", false));
        assertThat(e.getMessage(), containsString("over plain HTTP"));
        assertDoesNotThrow(() -> ConnectClient.parseUrl("http://connect:8484", true));
        // a name that merely starts like a loopback address is still a name
        assertThrows(ConnectClient.Failure.class, () -> ConnectClient.parseUrl("http://127.0.0.1.example.com", false));
        for (String bad : List.of("", "connect:8484", "ftp://connect", "https://user:pw@connect", "https://connect/?a=b", "https://connect/#x")) {
            assertThrows(ConnectClient.Failure.class, () -> ConnectClient.parseUrl(bad, true), bad);
        }
    }

    @Test
    void onlyConnectTokens(JenkinsRule r) {
        assertThat(ConnectClient.tokenProblem(Secret.fromString("opwc_abc")), is(nullValue()));
        assertThat(ConnectClient.tokenProblem(Secret.fromString("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln")), is(nullValue()));
        assertThat(ConnectClient.tokenProblem(Secret.fromString("opw_sa_abc")), containsString("service account token"));
        assertThat(ConnectClient.tokenProblem(Secret.fromString("opwc_a b")), containsString("Expected a Connect access token"));
        assertThat(ConnectClient.tokenProblem(Secret.fromString("")), containsString("Enter a Connect access token"));
    }

    @Test
    void multiLineValuesAreMaskedLineByLine() {
        assertThat(Resolver.masked(List.of("one", "", "a\nbc\n  indented-line\r\nlast")),
                is(List.of("one", "a\nbc\n  indented-line\r\nlast", "  indented-line", "indented-line", "last")));
    }
}
