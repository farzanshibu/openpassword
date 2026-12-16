package org.openpassword.jenkins;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.Util;
import hudson.model.AbstractDescribableImpl;
import hudson.model.Descriptor;
import hudson.util.FormValidation;
import java.util.regex.Pattern;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.QueryParameter;

/** One entry of the global configuration: a credentials ID and the {@code opw://} reference behind it. */
public class OpenPasswordCredentialReference extends AbstractDescribableImpl<OpenPasswordCredentialReference> {

    // the characters the credentials plugin allows in IDs
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9_.-]+");

    @NonNull
    private final String id;

    @NonNull
    private final String ref;

    @NonNull
    private String description = "";

    @DataBoundConstructor
    public OpenPasswordCredentialReference(@CheckForNull String id, @CheckForNull String ref) {
        this.id = Util.fixNull(id).trim();
        this.ref = Util.fixNull(ref).trim();
    }

    @NonNull
    public String getId() {
        return id;
    }

    @NonNull
    public String getRef() {
        return ref;
    }

    @NonNull
    public String getDescription() {
        return description;
    }

    @DataBoundSetter
    public void setDescription(@CheckForNull String description) {
        this.description = Util.fixNull(description).trim();
    }

    @CheckForNull
    static String idProblem(String id) {
        return ID.matcher(id).matches() ? null : "\"" + id + "\" isn't a valid credentials ID (letters, digits, _, - and .).";
    }

    @Extension
    public static class DescriptorImpl extends Descriptor<OpenPasswordCredentialReference> {

        @NonNull
        @Override
        public String getDisplayName() {
            return "Credential";
        }

        public FormValidation doCheckId(@QueryParameter String value) {
            String v = Util.fixNull(value).trim();
            String problem = v.isEmpty() ? null : idProblem(v);
            return problem == null ? FormValidation.ok() : FormValidation.error(problem);
        }

        public FormValidation doCheckRef(@QueryParameter String value) {
            String v = Util.fixNull(value).trim();
            String problem = v.isEmpty() ? null : OpenPasswordSecret.refProblem(v);
            return problem == null ? FormValidation.ok() : FormValidation.error(problem);
        }
    }
}
