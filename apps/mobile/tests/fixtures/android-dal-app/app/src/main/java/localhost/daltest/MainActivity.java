package localhost.daltest;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/** A native login screen: package localhost.daltest, so OpenPassword looks for the "localhost" site's assetlinks.json. */
public class MainActivity extends Activity {
  @Override protected void onCreate(Bundle b) {
    super.onCreate(b);
    LinearLayout l = new LinearLayout(this);
    l.setOrientation(LinearLayout.VERTICAL);
    l.setPadding(48, 160, 48, 48);
    TextView title = new TextView(this);
    title.setText("DAL test app — sign in");
    title.setTextSize(22);
    EditText user = new EditText(this);
    user.setHint("Username");
    user.setAutofillHints(View.AUTOFILL_HINT_USERNAME);
    user.setInputType(InputType.TYPE_CLASS_TEXT);
    EditText pass = new EditText(this);
    pass.setHint("Password");
    pass.setAutofillHints(View.AUTOFILL_HINT_PASSWORD);
    pass.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
    TextView out = new TextView(this);
    Button go = new Button(this);
    go.setText("Sign in");
    go.setOnClickListener(v -> out.setText("signed in as " + user.getText() + " (" + pass.getText().length() + " chars)"));
    l.addView(title);
    l.addView(user);
    l.addView(pass);
    l.addView(go);
    l.addView(out);
    setContentView(l);
  }
}
