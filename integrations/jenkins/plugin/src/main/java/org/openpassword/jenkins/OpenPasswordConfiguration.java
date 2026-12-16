package org.openpassword.jenkins;

import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.ExtensionList;
import hudson.Util;
import hudson.security.ACL;
import hudson.util.ListBoxModel;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import jenkins.model.GlobalConfiguration;
import jenkins.model.Jenkins;
import net.sf.json.JSONObject;
import org.jenkinsci.Symbol;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.StaplerRequest2;

/**
 * Manage Jenkins → System → OpenPassword: {@code opw://} references offered to every job as ordinary "Secret text"
 * credentials, and the Connect credentials that resolve them. Only administrators can change this, so a job gets
 * exactly the references listed here, not everything the Connect token can read.
 */
@Extension
@Symbol("openPassword")
public class OpenPasswordConfiguration extends GlobalConfiguration {

    @CheckForNull
    private String connect;

    @CheckForNull
    private List<OpenPasswordCredentialReference> credentials;

    public OpenPasswordConfiguration() {
        load();
    }

    @NonNull
    public static OpenPasswordConfiguration get() {
        return ExtensionList.lookupSingleton(OpenPasswordConfiguration.class);
    }

    /** The ID of the "OpenPassword Connect" credentials (system level; "System" scope keeps jobs from using them directly). */
    @CheckForNull
    public String getConnect() {
        return connect;
    }

    @DataBoundSetter
    public void setConnect(@CheckForNull String connect) {
        this.connect = Util.fixEmptyAndTrim(connect);
        save();
    }

    @NonNull
    public List<OpenPasswordCredentialReference> getCredentials() {
        return credentials == null ? List.of() : Collections.unmodifiableList(credentials);
    }

    @DataBoundSetter
    public void setCredentials(@CheckForNull List<OpenPasswordCredentialReference> credentials) {
        this.credentials = credentials == null ? new ArrayList<>() : new ArrayList<>(credentials);
        save();
    }

    @Override
    public boolean configure(StaplerRequest2 req, JSONObject json) throws FormException {
        // checked before anything changes; a list with no entries is missing from the form
        List<OpenPasswordCredentialReference> list = req.bindJSONToList(OpenPasswordCredentialReference.class, json.opt("credentials"));
        check(list);
        connect = Util.fixEmptyAndTrim(json.optString("connect"));
        credentials = new ArrayList<>(list);
        save();
        return true;
    }

    private static void check(List<OpenPasswordCredentialReference> list) throws FormException {
        Set<String> ids = new HashSet<>();
        for (OpenPasswordCredentialReference r : list) {
            String problem = OpenPasswordCredentialReference.idProblem(r.getId());
            if (problem == null) {
                problem = OpenPasswordSecret.refProblem(r.getRef());
            }
            if (problem == null && !ids.add(r.getId())) {
                problem = "The ID \"" + r.getId() + "\" is used twice.";
            }
            if (problem != null) {
                throw new FormException("OpenPassword: " + problem, "credentials");
            }
        }
    }

    /** The Connect credentials, as Jenkins itself sees them (so "System" scope is fine), or null. */
    @CheckForNull
    OpenPasswordConnectCredentials connectCredentials() {
        if (connect == null) {
            return null;
        }
        return CredentialsMatchers.firstOrNull(
                CredentialsProvider.lookupCredentialsInItemGroup(OpenPasswordConnectCredentials.class, Jenkins.get(), ACL.SYSTEM2, List.of()),
                CredentialsMatchers.withId(connect));
    }

    public ListBoxModel doFillConnectItems(@QueryParameter String connect) {
        return Fields.connectItems(null, connect);
    }
}
