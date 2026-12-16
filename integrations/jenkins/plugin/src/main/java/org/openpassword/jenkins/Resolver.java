package org.openpassword.jenkins;

import com.cloudbees.plugins.credentials.CredentialsProvider;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.AbortException;
import hudson.Util;
import hudson.model.Run;
import hudson.model.TaskListener;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** What the Pipeline step and the Freestyle wrapper share: checking the list, finding the credentials, asking Connect. */
final class Resolver {

    private Resolver() {}

    /** Environment variable name to reference, in the order given; refuses a bad list before anything is sent. */
    @NonNull
    static Map<String, String> references(@CheckForNull List<OpenPasswordSecret> secrets) throws AbortException {
        if (secrets == null || secrets.isEmpty()) {
            throw new AbortException("OpenPassword: list the secrets to load, such as secrets: [[envVar: 'DB_PASSWORD', ref: 'opw://CI/db/password']].");
        }
        Map<String, String> refs = new LinkedHashMap<>();
        for (OpenPasswordSecret s : secrets) {
            String problem = OpenPasswordSecret.nameProblem(s.getEnvVar());
            if (problem != null) {
                throw new AbortException("OpenPassword: " + problem);
            }
            problem = OpenPasswordSecret.refProblem(s.getRef());
            if (problem != null) {
                throw new AbortException("OpenPassword: " + s.getEnvVar() + ": " + problem);
            }
            if (refs.put(s.getEnvVar(), s.getRef()) != null) {
                throw new AbortException("OpenPassword: " + s.getEnvVar() + " is listed twice.");
            }
        }
        return refs;
    }

    /** The Connect credentials a build may use, looked up as credentials-binding does (folders, authorization, tracking). */
    @NonNull
    static OpenPasswordConnectCredentials credentials(@NonNull Run<?, ?> run, @CheckForNull String id) throws AbortException {
        String i = Util.fixEmptyAndTrim(id);
        if (i == null) {
            throw new AbortException("OpenPassword: name the credentials of the Connect server, such as connect: 'openpassword-connect'.");
        }
        OpenPasswordConnectCredentials c = CredentialsProvider.findCredentialById(i, OpenPasswordConnectCredentials.class, run);
        if (c == null) {
            throw new AbortException("OpenPassword: there are no \"OpenPassword Connect\" credentials with the ID \"" + i + "\" that this job can use.");
        }
        return c;
    }

    /** Resolves every reference with one request, or fails the build with a message that names no secret value. */
    @NonNull
    static Map<String, String> resolve(@NonNull Run<?, ?> run, @NonNull TaskListener listener, @CheckForNull String connect, @CheckForNull List<OpenPasswordSecret> secrets)
            throws IOException, InterruptedException {
        Map<String, String> refs = references(secrets);
        OpenPasswordConnectCredentials c = credentials(run, connect);
        try {
            ConnectClient client = ConnectClient.of(c);
            Map<String, String> values = client.resolve(refs);
            listener.getLogger().println("OpenPassword: " + String.join(", ", values.keySet()) + " from " + client.getUrl() + " (masked in this log)");
            return values;
        } catch (ConnectClient.Failure e) {
            throw new AbortException("OpenPassword: " + e.getMessage() + hint(e, c.getId()));
        }
    }

    static String hint(ConnectClient.Failure e, String id) {
        if (e.status == 401) {
            return " Check the access token in the credentials \"" + id + "\" (opw connect token list).";
        }
        if (e.status == 403) {
            return " The access token, or the service account Connect signs in with, can't use that vault.";
        }
        return "";
    }

    /**
     * What to mask: each value, and each line of a multi-line value of three characters or more, because the log is
     * masked line by line and a secret printed whole is spread over several lines.
     */
    @NonNull
    static List<String> masked(@NonNull Collection<String> values) {
        Set<String> out = new LinkedHashSet<>();
        for (String v : values) {
            if (v.isEmpty()) {
                continue;
            }
            out.add(v);
            if (v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0) {
                for (String line : v.split("\\r\\n|\\r|\\n")) {
                    if (line.trim().length() >= 3) {
                        out.add(line);
                        out.add(line.trim());
                    }
                }
            }
        }
        return new ArrayList<>(out);
    }
}
