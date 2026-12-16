package org.openpassword.jenkins;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.AbortException;
import hudson.EnvVars;
import hudson.Extension;
import hudson.FilePath;
import hudson.Launcher;
import hudson.Util;
import hudson.console.ConsoleLogFilter;
import hudson.model.AbstractBuild;
import hudson.model.AbstractProject;
import hudson.model.Item;
import hudson.model.Run;
import hudson.model.TaskListener;
import hudson.model.listeners.RunListener;
import hudson.tasks.BuildWrapperDescriptor;
import hudson.util.ListBoxModel;
import java.io.IOException;
import java.io.OutputStream;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import jenkins.tasks.SimpleBuildWrapper;
import org.jenkinsci.plugins.credentialsbinding.masking.SecretPatterns;
import org.kohsuke.stapler.AncestorInPath;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.QueryParameter;

/** Freestyle: "Set environment variables from OpenPassword" under Build Environment. */
public class OpenPasswordBuildWrapper extends SimpleBuildWrapper {

    // The log filter is made before setUp knows the values, so it looks them up by build (as credentials-binding does).
    private static final Map<String, Set<String>> VALUES = new ConcurrentHashMap<>();
    private static final Map<String, Pattern> PATTERNS = new ConcurrentHashMap<>();

    @CheckForNull
    private final String connect;

    @NonNull
    private final List<OpenPasswordSecret> secrets;

    @DataBoundConstructor
    public OpenPasswordBuildWrapper(@CheckForNull String connect, @CheckForNull List<OpenPasswordSecret> secrets) {
        this.connect = Util.fixEmptyAndTrim(connect);
        this.secrets = secrets != null ? new ArrayList<>(secrets) : new ArrayList<>();
    }

    @CheckForNull
    public String getConnect() {
        return connect;
    }

    @NonNull
    public List<OpenPasswordSecret> getSecrets() {
        return Collections.unmodifiableList(secrets);
    }

    @Override
    public void setUp(Context context, Run<?, ?> build, FilePath workspace, Launcher launcher, TaskListener listener, EnvVars initialEnvironment)
            throws IOException, InterruptedException {
        if (!(build instanceof AbstractBuild)) {
            // masking here relies on the log being written on the controller, which isn't so in Pipeline
            throw new AbortException("OpenPassword: in a Pipeline, use the withOpenPassword step instead of wrap.");
        }
        Map<String, String> values = Resolver.resolve(build, listener, connect, secrets);
        mask(build.getExternalizableId(), Resolver.masked(values.values()));
        values.forEach(context::env);
    }

    @Override
    public void makeSensitiveBuildVariables(AbstractBuild build, Set<String> sensitiveVariables) {
        for (OpenPasswordSecret s : secrets) {
            sensitiveVariables.add(s.getEnvVar());
        }
    }

    private static synchronized void mask(String runId, List<String> values) {
        if (values.isEmpty()) {
            return;
        }
        Set<String> all = VALUES.computeIfAbsent(runId, k -> new LinkedHashSet<>());
        all.addAll(values);
        PATTERNS.put(runId, SecretPatterns.getAggregateSecretPattern(all));
    }

    private static synchronized void forget(String runId) {
        VALUES.remove(runId);
        PATTERNS.remove(runId);
    }

    @Override
    public ConsoleLogFilter createLoggerDecorator(@NonNull Run<?, ?> build) {
        return new Masker(build.getExternalizableId(), build.getCharset().name());
    }

    private static final class Masker extends ConsoleLogFilter implements Serializable {

        private static final long serialVersionUID = 1L;
        private final String runId;
        private final String charsetName;

        Masker(String runId, String charsetName) {
            this.runId = runId;
            this.charsetName = charsetName;
        }

        @Override
        public OutputStream decorateLogger(Run build, OutputStream logger) {
            // MaskingOutputStream asks again on each line while this is null, then keeps the first pattern it gets
            return new SecretPatterns.MaskingOutputStream(logger, () -> PATTERNS.get(runId), charsetName);
        }
    }

    /** Drops what a finished build had to mask. */
    @Extension
    public static final class Cleanup extends RunListener<Run<?, ?>> {
        @Override
        public void onFinalized(Run<?, ?> run) {
            forget(run.getExternalizableId());
        }
    }

    @Extension
    public static final class DescriptorImpl extends BuildWrapperDescriptor {

        @NonNull
        @Override
        public String getDisplayName() {
            return "Set environment variables from OpenPassword";
        }

        @Override
        public boolean isApplicable(AbstractProject<?, ?> item) {
            return true;
        }

        public ListBoxModel doFillConnectItems(@AncestorInPath Item item, @QueryParameter String connect) {
            return Fields.connectItems(item, connect);
        }
    }
}
