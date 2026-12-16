package org.openpassword.jenkins;

import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.CredentialsSnapshotTaker;
import com.cloudbees.plugins.credentials.CredentialsUnavailableException;
import com.cloudbees.plugins.credentials.impl.BaseStandardCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.util.Secret;
import java.io.IOException;
import java.util.Map;
import org.jenkinsci.plugins.plaincredentials.StringCredentials;

/**
 * A "Secret text" credential whose value is an {@code opw://} reference, resolved through Connect each time it is used.
 * Made by {@link OpenPasswordCredentialsProvider} from the global configuration; never stored.
 */
public final class OpenPasswordStringCredentials extends BaseStandardCredentials implements StringCredentials {

    private static final long serialVersionUID = 1L;

    @NonNull
    private final String ref;

    /** Set only in a snapshot, which may travel to an agent: there is no Connect configuration there. */
    @CheckForNull
    private final Secret resolved;

    OpenPasswordStringCredentials(@NonNull String id, @NonNull String description, @NonNull String ref) {
        this(id, description, ref, null);
    }

    private OpenPasswordStringCredentials(@NonNull String id, @NonNull String description, @NonNull String ref, @CheckForNull Secret resolved) {
        super(CredentialsScope.GLOBAL, id, description);
        this.ref = ref;
        this.resolved = resolved;
    }

    @NonNull
    public String getRef() {
        return ref;
    }

    @NonNull
    @Override
    public Secret getSecret() {
        if (resolved != null) {
            return resolved;
        }
        OpenPasswordConfiguration config = OpenPasswordConfiguration.get();
        OpenPasswordConnectCredentials connect = config.connectCredentials();
        if (connect == null) {
            throw new CredentialsUnavailableException("secret", config.getConnect() == null
                    ? "OpenPassword: choose the Connect credentials in Manage Jenkins → System → OpenPassword."
                    : "OpenPassword: there are no \"OpenPassword Connect\" credentials with the ID \"" + config.getConnect() + "\" at the system level.");
        }
        try {
            // keyed by this ID, so Connect's error message names it
            return Secret.fromString(ConnectClient.of(connect).resolve(Map.of(getId(), ref)).get(getId()));
        } catch (ConnectClient.Failure e) {
            throw new CredentialsUnavailableException("secret", "OpenPassword: " + e.getMessage() + Resolver.hint(e, connect.getId()));
        } catch (IOException e) {
            throw new CredentialsUnavailableException("secret", "OpenPassword: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CredentialsUnavailableException("secret", "OpenPassword: interrupted while resolving " + getId() + ".");
        }
    }

    @Extension
    public static final class DescriptorImpl extends BaseStandardCredentialsDescriptor {

        @NonNull
        @Override
        public String getDisplayName() {
            return "OpenPassword secret reference";
        }

        /** Only made by the provider: not a kind to add to a credentials store by hand. */
        @Override
        public boolean isApplicable(CredentialsProvider provider) {
            return provider instanceof OpenPasswordCredentialsProvider;
        }
    }

    /** What goes to an agent carries the resolved value. */
    @Extension
    public static final class SnapshotTaker extends CredentialsSnapshotTaker<OpenPasswordStringCredentials> {

        @Override
        public Class<OpenPasswordStringCredentials> type() {
            return OpenPasswordStringCredentials.class;
        }

        @NonNull
        @Override
        public OpenPasswordStringCredentials snapshot(@NonNull OpenPasswordStringCredentials c) {
            return c.resolved != null ? c : new OpenPasswordStringCredentials(c.getId(), c.getDescription(), c.ref, c.getSecret());
        }
    }
}
