package org.openpassword.jenkins;

import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.domains.DomainRequirement;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.ItemGroup;
import hudson.security.ACL;
import java.util.ArrayList;
import java.util.List;
import org.springframework.security.core.Authentication;

/**
 * Offers the references of the global configuration as "Secret text" credentials, to every job, like global credentials
 * of the system store. Nothing is asked of Connect until a build uses one.
 */
@Extension
public class OpenPasswordCredentialsProvider extends CredentialsProvider {

    @NonNull
    @Override
    public <C extends Credentials> List<C> getCredentialsInItemGroup(
            @NonNull Class<C> type,
            @CheckForNull ItemGroup itemGroup,
            @CheckForNull Authentication authentication,
            @NonNull List<DomainRequirement> domainRequirements) {
        List<C> out = new ArrayList<>();
        // as the system store: lookups for a build are made as SYSTEM, after the build's own permission checks
        if (!ACL.SYSTEM2.equals(authentication) || !type.isAssignableFrom(OpenPasswordStringCredentials.class)) {
            return out;
        }
        for (OpenPasswordCredentialReference r : OpenPasswordConfiguration.get().getCredentials()) {
            out.add(type.cast(new OpenPasswordStringCredentials(r.getId(), r.getDescription(), r.getRef())));
        }
        return out;
    }
}
