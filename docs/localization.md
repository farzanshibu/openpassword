# Localization

OpenPassword is translated into Spanish (es), French (fr), German (de), Brazilian Portuguese (pt-BR), Japanese (ja)
and Simplified Chinese (zh-CN). English is the source language.

**The translations are machine-written and have not been reviewed by native speakers.** Have each language
reviewed before presenting it as finished, especially the sentences about encryption, recovery and deletion.

## How it works

- The runtime is `packages/core/src/i18n/index.ts`. The English text is the key: `t("Save")`,
  `t("Signed in as {email}", { email })`, `tn("{count} item", "{count} items", n)`, and `msg("…")` for text kept
  in a table and translated where it is shown. A missing translation shows the English.
- Text defined in `packages/core` (category and field names, permissions, Watchtower, importer and error
  messages) is in `packages/core/src/i18n/locales/<code>.json`, shared by every app.
- The web app's own text is in `apps/web/src/locales/<code>.json`. It also covers the server's error messages
  that people see: the server marks them with `msg()` and stays English; the client translates them on arrival.
- Field labels, section titles and menu values saved inside items stay English in the data. Show them with
  `templateText()`, `categoryName()` or `categoryPlural()`.

### Web app

- The choice is the `opw-locale` cookie; without it ("System default") the browser's languages decide. The server
  reads it (or `Accept-Language`) for `<html lang>` and page titles. It never switches the runtime's language.
- English pages render on the server. Other languages render in the browser once their catalog has loaded
  (`components/i18n/locale-provider.tsx`), so server and browser never disagree.
- Each language is a separate file, downloaded only by people who use it, and added to the offline cache.
- Dates and numbers: `uiLocale()` and `formatNumber()` from `lib/locale.ts`.
- For a sentence with markup, keep it whole: `rich(t("Read the <a>guide</a>"), { a: … })` (`lib/i18n-rich.tsx`).

## Checking

    node scripts/i18n-check.mjs packages/core/src packages/core/src/i18n/locales
    node scripts/i18n-check.mjs apps/web/src apps/web/src/locales

Both run in `scripts/ci.sh checks`. They fail on a missing text or a changed `{placeholder}`.

## Writing translatable text

- Whole sentences, never assembled from pieces: word order and grammar differ. Use two sentences or two keys
  rather than splicing in "s", "and", or a verb form.
- Counts go through `tn()`.
- Never translate something that is stored, compared or sent: ids, values saved in items, default vault names,
  the phrase someone has to type to confirm an erasure.

## Adding a language

1. Add `{ code, name }` to `LOCALES` in `packages/core/src/i18n/index.ts` (and teach `matchLocale` about it if
   the language tag needs special handling).
2. Add `<code>.json` to both catalog directories above (and those of the other apps).
3. Add the loader in `apps/web/src/lib/i18n.ts`, and the code to `LOCALES` in `scripts/i18n-check.mjs`.
4. Run the checks, then look through the app for clipped text.

## What is not translated

- Emails the server sends, and the command-line tool (`opw`).
- Server error messages that carry a value (a date, a count, a name), and messages meant for programs (the
  Events API, SCIM, metrics).
- Data: items, vault and group names, the built-in vaults and the Starter Kit items created at sign-up, default
  titles such as "Untitled Login", the device names a browser reports.
- Product and protocol names (OpenPassword, Watchtower, Secret Key's `K2-…` format, SCIM, SSO, CSV, JSON), and the
  column and file names of other apps' exports.
- The web app manifest.

## Glossary

Use these terms. "You" is informal in es (tú), pt-BR (você) and zh-CN (你), formal in fr (vous) and de (Sie);
Japanese uses です/ます. "OpenPassword", "Watchtower", "SCIM", "Duo" and key names stay as they are. No other
password manager is named in a translation (names of import sources arrive as `{placeholders}`).

| English | es | fr | de | pt-BR | ja | zh-CN |
| --- | --- | --- | --- | --- | --- | --- |
| vault | caja fuerte | coffre | Tresor | cofre | 保管庫 | 保险库 |
| item | elemento | élément | Eintrag | item | アイテム | 项目 |
| password | contraseña | mot de passe | Passwort | senha | パスワード | 密码 |
| account password | contraseña de la cuenta | mot de passe du compte | Kontopasswort | senha da conta | アカウントのパスワード | 账户密码 |
| Secret Key | clave secreta | clé secrète | Geheimschlüssel | Chave secreta | シークレットキー | 机密密钥 |
| security key | llave de seguridad | clé de sécurité | Sicherheitsschlüssel | chave de segurança | セキュリティキー | 安全密钥 |
| passkey | clave de acceso | clé d’accès | Passkey | chave de acesso | パスキー | 通行密钥 |
| Emergency Kit | Kit de emergencia | Kit d’urgence | Notfall-Kit | Kit de Emergência | エマージェンシーキット | 应急包 |
| recovery code | código de recuperación | code de récupération | Wiederherstellungscode | código de recuperação | リカバリーコード | 恢复代码 |
| account recovery | recuperación de cuentas | récupération de compte | Kontowiederherstellung | recuperação de conta | アカウントの復旧 | 账户恢复 |
| recovery key | clave de recuperación | clé de récupération | Wiederherstellungsschlüssel | chave de recuperação | 復旧キー | 恢复密钥 |
| one-time password | contraseña de un solo uso | mot de passe à usage unique | Einmalpasswort | senha de uso único | ワンタイムパスワード | 一次性密码 |
| two-factor authentication | autenticación de dos factores | authentification à deux facteurs | Zwei-Faktor-Authentifizierung | autenticação de dois fatores | 2要素認証 | 两步验证 |
| single sign-on | inicio de sesión único | authentification unique | Single Sign-on | login único | シングルサインオン | 单点登录 |
| sign in / out | iniciar / cerrar sesión | se connecter / se déconnecter | anmelden / abmelden | entrar / sair | サインイン / サインアウト | 登录 / 退出登录 |
| sign up | crear cuenta | créer un compte | registrieren | criar conta | アカウント登録 | 注册 |
| lock / unlock | bloquear / desbloquear | verrouiller / déverrouiller | sperren / entsperren | bloquear / desbloquear | ロック / ロック解除 | 锁定 / 解锁 |
| fill (a form) | rellenar | remplir | ausfüllen | preencher | 入力する | 填充 |
| Archive | Archivo | Archives | Archiv | Arquivo | アーカイブ | 归档 |
| Recently Deleted | Eliminados recientemente | Supprimés récemment | Kürzlich gelöscht | Excluídos recentemente | 最近削除した項目 | 最近删除 |
| Travel Mode | Modo de viaje | Mode voyage | Reisemodus | Modo de viagem | トラベルモード | 旅行模式 |
| admin console | consola de administración | console d’administration | Administrationskonsole | console de administração | 管理コンソール | 管理控制台 |
| owner / administrator | propietario / administrador | propriétaire / administrateur | Inhaber / Administrator | proprietário / administrador | オーナー / 管理者 | 所有者 / 管理员 |
| member / guest | miembro / invitado | membre / invité | Mitglied / Gast | membro / convidado | メンバー / ゲスト | 成员 / 访客 |
| group | grupo | groupe | Gruppe | grupo | グループ | 群组 |
| invitation | invitación | invitation | Einladung | convite | 招待 | 邀请 |
| share link | enlace para compartir | lien de partage | Freigabelink | link de compartilhamento | 共有リンク | 分享链接 |
| device | dispositivo | appareil | Gerät | dispositivo | デバイス | 设备 |
| attachment | archivo adjunto | pièce jointe | Anhang | anexo | 添付ファイル | 附件 |
| Secure Note | nota segura | note sécurisée | sichere Notiz | Nota segura | セキュアノート | 安全笔记 |
| Settings | Ajustes | Réglages | Einstellungen | Ajustes | 設定 | 设置 |
| policy | política | politique / règle | Richtlinie | política | ポリシー | 策略 |
| Favorites | Favoritos | Favoris | Favoriten | Favoritos | お気に入り | 收藏 |
| service account | cuenta de servicio | compte de service | Dienstkonto | conta de serviço | サービスアカウント | 服务账户 |
| encryption / encrypted | cifrado | chiffrement / chiffré | Verschlüsselung / verschlüsselt | criptografia / criptografado | 暗号化 | 加密 |
