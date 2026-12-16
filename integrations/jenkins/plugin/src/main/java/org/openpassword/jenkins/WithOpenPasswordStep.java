package org.openpassword.jenkins;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.EnvVars;
import hudson.Extension;
import hudson.Util;
import hudson.model.Item;
import hudson.model.Run;
import hudson.model.TaskListener;
import hudson.util.ListBoxModel;
import hudson.util.Secret;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.jenkinsci.plugins.credentialsbinding.masking.SecretPatterns;
import org.jenkinsci.plugins.workflow.log.TaskListenerDecorator;
import org.jenkinsci.plugins.workflow.steps.BodyExecutionCallback;
import org.jenkinsci.plugins.workflow.steps.EnvironmentExpander;
import org.jenkinsci.plugins.workflow.steps.GeneralNonBlockingStepExecution;
import org.jenkinsci.plugins.workflow.steps.Step;
import org.jenkinsci.plugins.workflow.steps.StepContext;
import org.jenkinsci.plugins.workflow.steps.StepDescriptor;
import org.jenkinsci.plugins.workflow.steps.StepExecution;
import org.kohsuke.stapler.AncestorInPath;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.QueryParameter;

/**
 * {@code withOpenPassword(connect: 'credentials-id', secrets: [[envVar: 'NAME', ref: 'opw://vault/item/field']]) { … }}
 *
 * <p>Resolves the references through Connect before the block starts, sets the variables only inside the block, and
 * masks their values in the build log, the way {@code withCredentials} does.
 */
public class WithOpenPasswordStep extends Step {

    @CheckForNull
    private final String connect;

    @NonNull
    private final List<OpenPasswordSecret> secrets;

    @DataBoundConstructor
    public WithOpenPasswordStep(@CheckForNull String connect, @CheckForNull List<OpenPasswordSecret> secrets) {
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
    public StepExecution start(StepContext context) {
        return new Execution(this, context);
    }

    static final class Execution extends GeneralNonBlockingStepExecution {

        private static final long serialVersionUID = 1L;

        // only needed until the block starts
        private final transient WithOpenPasswordStep step;

        Execution(WithOpenPasswordStep step, StepContext context) {
            super(context);
            this.step = step;
        }

        @Override
        public boolean start() throws Exception {
            // Connect is asked from a background thread, never the CPS VM thread
            run(this::doStart);
            return false;
        }

        private void doStart() throws Exception {
            StepContext context = getContext();
            Run<?, ?> run = context.get(Run.class);
            TaskListener listener = context.get(TaskListener.class);
            Map<String, String> values = Resolver.resolve(run, listener, step.connect, step.secrets);
            Map<String, Secret> overrides = new LinkedHashMap<>();
            values.forEach((k, v) -> overrides.put(k, Secret.fromString(v)));
            var body = context.newBodyInvoker()
                    .withContext(EnvironmentExpander.merge(context.get(EnvironmentExpander.class), new Overrider(overrides)));
            List<String> masked = Resolver.masked(values.values());
            if (!masked.isEmpty()) {
                body.withContext(TaskListenerDecorator.merge(context.get(TaskListenerDecorator.class), new Masker(masked, run.getCharset().name())));
            }
            body.withCallback(BodyExecutionCallback.wrap(context)).start();
        }
    }

    /** Sets the variables inside the block. Values are kept as {@link Secret}s, so they are encrypted at rest. */
    private static final class Overrider extends EnvironmentExpander {

        private static final long serialVersionUID = 1L;
        private final Map<String, Secret> overrides;

        Overrider(Map<String, Secret> overrides) {
            this.overrides = overrides;
        }

        @Override
        public void expand(@NonNull EnvVars env) {
            overrides.forEach((k, v) -> env.override(k, v.getPlainText()));
        }

        /** Lets Pipeline warn when one of these is interpolated into a step's arguments by Groovy. */
        @NonNull
        @Override
        public Set<String> getSensitiveVariables() {
            return Collections.unmodifiableSet(overrides.keySet());
        }
    }

    /**
     * Masks the values in everything the block writes to the log, on the agent too (it is serialized there with the
     * listener). The same patterns as {@code withCredentials}, so quoted and escaped forms are caught as well.
     */
    static final class Masker extends TaskListenerDecorator {

        private static final long serialVersionUID = 1L;
        private final Secret pattern;
        private final String charsetName;

        Masker(Collection<String> values, String charsetName) {
            this.pattern = Secret.fromString(SecretPatterns.getAggregateSecretPattern(values).pattern());
            this.charsetName = charsetName;
        }

        @NonNull
        @Override
        public OutputStream decorate(@NonNull OutputStream logger) {
            Pattern p = Pattern.compile(pattern.getPlainText());
            return new SecretPatterns.MaskingOutputStream(logger, () -> p, charsetName);
        }
    }

    @Extension
    public static class DescriptorImpl extends StepDescriptor {

        @Override
        public String getFunctionName() {
            return "withOpenPassword";
        }

        @NonNull
        @Override
        public String getDisplayName() {
            return "Set environment variables from OpenPassword";
        }

        @Override
        public boolean takesImplicitBlockArgument() {
            return true;
        }

        @Override
        public Set<? extends Class<?>> getRequiredContext() {
            return Set.of(Run.class, TaskListener.class);
        }

        public ListBoxModel doFillConnectItems(@AncestorInPath Item item, @QueryParameter String connect) {
            return Fields.connectItems(item, connect);
        }
    }
}
