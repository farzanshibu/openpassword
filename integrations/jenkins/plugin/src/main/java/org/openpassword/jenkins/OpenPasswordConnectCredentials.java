package org.openpassword.jenkins;

import com.cloudbees.plugins.credentials.CredentialsNameProvider;
import com.cloudbees.plugins.credentials.NameWith;
import com.cloudbees.plugins.credentials.common.StandardCredentials;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Util;
import hudson.util.Secret;

/** Where an OpenPassword Connect server is, and the access token ({@code opwc_…}) to send it. */
@NameWith(value = OpenPasswordConnectCredentials.NameProvider.class, priority = 32)
public interface OpenPasswordConnectCredentials extends StandardCredentials {

    /** Such as {@code http://127.0.0.1:8484}. */
    @NonNull
    String getUrl();

    @NonNull
    Secret getToken();

    /** Whether plain HTTP to a host other than loopback is allowed. */
    boolean isAllowPlainHttp();

    class NameProvider extends CredentialsNameProvider<OpenPasswordConnectCredentials> {
        @NonNull
        @Override
        public String getName(@NonNull OpenPasswordConnectCredentials c) {
            String description = Util.fixEmptyAndTrim(c.getDescription());
            return "OpenPassword Connect " + c.getUrl() + (description != null ? " (" + description + ")" : "");
        }
    }
}
