package org.openpassword.jenkins;

import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.common.StandardListBoxModel;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import hudson.Util;
import hudson.model.Item;
import hudson.model.Queue;
import hudson.model.queue.Tasks;
import hudson.security.ACL;
import hudson.util.ListBoxModel;
import jenkins.model.Jenkins;

/** Form helpers shared by the step, the build wrapper and the global configuration. */
final class Fields {

    private Fields() {}

    /** The Connect credentials to choose from, for a job (or, without one, for Jenkins itself). */
    static ListBoxModel connectItems(@CheckForNull Item item, @CheckForNull String currentValue) {
        String current = Util.fixNull(currentValue);
        StandardListBoxModel result = new StandardListBoxModel();
        if (item == null) {
            if (!Jenkins.get().hasPermission(Jenkins.ADMINISTER)) {
                return result.includeCurrentValue(current);
            }
            return result.includeEmptyValue()
                    .includeAs(ACL.SYSTEM2, Jenkins.get(), OpenPasswordConnectCredentials.class)
                    .includeCurrentValue(current);
        }
        if (!item.hasPermission(Item.EXTENDED_READ) && !item.hasPermission(CredentialsProvider.USE_ITEM)) {
            return result.includeCurrentValue(current);
        }
        return result.includeEmptyValue()
                .includeAs(item instanceof Queue.Task t ? Tasks.getAuthenticationOf2(t) : ACL.SYSTEM2, item, OpenPasswordConnectCredentials.class)
                .includeCurrentValue(current);
    }
}
