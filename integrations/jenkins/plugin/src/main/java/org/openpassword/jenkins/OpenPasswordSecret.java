package org.openpassword.jenkins;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.Util;
import hudson.model.AbstractDescribableImpl;
import hudson.model.Descriptor;
import hudson.util.FormValidation;
import java.io.Serializable;
import java.util.regex.Pattern;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.QueryParameter;

/** One environment variable and the {@code opw://} reference whose value it gets. */
public class OpenPasswordSecret extends AbstractDescribableImpl<OpenPasswordSecret> implements Serializable {

    private static final long serialVersionUID = 1L;
    static final Pattern NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");
    static final String SCHEME = "opw://";

    @NonNull
    private final String envVar;

    @NonNull
    private final String ref;

    @DataBoundConstructor
    public OpenPasswordSecret(@CheckForNull String envVar, @CheckForNull String ref) {
        this.envVar = Util.fixNull(envVar).trim();
        this.ref = Util.fixNull(ref).trim();
    }

    @NonNull
    public String getEnvVar() {
        return envVar;
    }

    @NonNull
    public String getRef() {
        return ref;
    }

    @CheckForNull
    static String nameProblem(String name) {
        return NAME.matcher(name).matches() ? null : "\"" + name + "\" isn't a valid environment variable name (letters, digits and _, not starting with a digit).";
    }

    @CheckForNull
    static String refProblem(String ref) {
        return ref.startsWith(SCHEME) && ref.length() > SCHEME.length() ? null : "References look like opw://vault/item/field.";
    }

    @Extension
    public static class DescriptorImpl extends Descriptor<OpenPasswordSecret> {

        @NonNull
        @Override
        public String getDisplayName() {
            return "Secret";
        }

        public FormValidation doCheckEnvVar(@QueryParameter String value) {
            String v = Util.fixNull(value).trim();
            String problem = v.isEmpty() ? null : nameProblem(v);
            return problem == null ? FormValidation.ok() : FormValidation.error(problem);
        }

        public FormValidation doCheckRef(@QueryParameter String value) {
            String v = Util.fixNull(value).trim();
            String problem = v.isEmpty() ? null : refProblem(v);
            return problem == null ? FormValidation.ok() : FormValidation.error(problem);
        }
    }
}
