package org.openpassword.jenkins;

import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.impl.BaseStandardCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.Util;
import hudson.model.Item;
import hudson.util.FormValidation;
import hudson.util.Secret;
import java.util.List;
import jenkins.model.Jenkins;
import org.jenkinsci.Symbol;
import org.kohsuke.stapler.AncestorInPath;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.verb.POST;

/** The "OpenPassword Connect" credentials kind: a Connect server URL and an access token, kept as a Jenkins secret. */
public class OpenPasswordConnectCredentialsImpl extends BaseStandardCredentials implements OpenPasswordConnectCredentials {

    private static final long serialVersionUID = 1L;

    @NonNull
    private final String url;

    @NonNull
    private final Secret token;

    private boolean allowPlainHttp;

    @DataBoundConstructor
    public OpenPasswordConnectCredentialsImpl(
            @CheckForNull CredentialsScope scope,
            @CheckForNull String id,
            @CheckForNull String description,
            @CheckForNull String url,
            @CheckForNull Secret token) {
        super(scope, id, description);
        this.url = Util.fixNull(url).trim();
        this.token = token != null ? token : Secret.fromString("");
    }

    @NonNull
    @Override
    public String getUrl() {
        return url;
    }

    @NonNull
    @Override
    public Secret getToken() {
        return token;
    }

    @Override
    public boolean isAllowPlainHttp() {
        return allowPlainHttp;
    }

    @DataBoundSetter
    public void setAllowPlainHttp(boolean allowPlainHttp) {
        this.allowPlainHttp = allowPlainHttp;
    }

    @Extension
    @Symbol("openPasswordConnect")
    public static class DescriptorImpl extends BaseStandardCredentialsDescriptor {

        @NonNull
        @Override
        public String getDisplayName() {
            return "OpenPassword Connect";
        }

        @Override
        public String getIconClassName() {
            return "symbol-key";
        }

        @POST
        public FormValidation doCheckUrl(@QueryParameter String value, @QueryParameter boolean allowPlainHttp) {
            if (Util.fixEmptyAndTrim(value) == null) {
                return FormValidation.ok();
            }
            try {
                ConnectClient.parseUrl(value, allowPlainHttp);
                return FormValidation.ok();
            } catch (ConnectClient.Failure e) {
                return FormValidation.error(e.getMessage());
            }
        }

        @POST
        public FormValidation doCheckToken(@QueryParameter String value) {
            if (Util.fixEmptyAndTrim(value) == null) {
                return FormValidation.ok();
            }
            String problem = ConnectClient.tokenProblem(Secret.fromString(value));
            return problem == null ? FormValidation.ok() : FormValidation.error(problem);
        }

        /** Asks the server for the vaults the token may use. Makes a request to a URL the user gives, so: POST, and configure permission. */
        @POST
        public FormValidation doTestConnection(
                @AncestorInPath Item item,
                @QueryParameter String url,
                @QueryParameter String token,
                @QueryParameter boolean allowPlainHttp) {
            if (item == null) {
                Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            } else {
                item.checkPermission(Item.CONFIGURE);
            }
            try {
                ConnectClient client = new ConnectClient(url, Secret.fromString(token), allowPlainHttp);
                if (!client.healthy()) {
                    return FormValidation.error("The server at " + client.getUrl() + " answered, but doesn't say it is healthy.");
                }
                List<String> vaults = client.vaults();
                return FormValidation.ok(vaults.isEmpty()
                        ? "Connected, but this token can't use any vault."
                        : "Connected. This token can use " + vaults.size() + (vaults.size() == 1 ? " vault: " : " vaults: ") + String.join(", ", vaults) + ".");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return FormValidation.error("Interrupted.");
            } catch (java.io.IOException e) {
                return FormValidation.error(e.getMessage());
            }
        }
    }
}
