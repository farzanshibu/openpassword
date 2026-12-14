/**
 * @openpassword/sdk — read secrets and manage OpenPassword items from scripts and services.
 *
 *   import { createClient } from "@openpassword/sdk";
 *   const tp = await createClient({ token: process.env.OPENPASSWORD_SERVICE_ACCOUNT_TOKEN });
 *   const password = await tp.secrets.resolve("opw://Production/database/password");
 *   await tp.close();
 */
export {
  Client,
  createClient,
  type ClientOptions,
  type Document,
  type Environment,
  type EnvironmentInput,
  type EnvironmentQuery,
  type EnvironmentSummary,
  type FieldInput,
  type ItemChanges,
  type ItemFilter,
  type ItemInput,
  type ItemSummary,
  type KeyOptions,
  type ShareLink,
  type ShareOptions,
  type VaultAccess,
  type VaultGrantResult,
  type VaultInput,
  type VaultSubject,
} from "./client.ts";
export { OpenPasswordError, type OpenPasswordErrorCode } from "./errors.ts";
export { parseServiceToken, type Credentials, type ServiceToken } from "./auth.ts";
export { parseRef, expandEnv, fieldReference, type SecretRef } from "./refs.ts";
export { findReferences } from "./inject.ts";
export { parseRecipe, describeRecipe } from "./recipe.ts";
export { parseCategory, categorySlug } from "./categories.ts";
export { parseDotenv, formatDotenv, type EnvVariable, type PinStorage, type VaultIcon } from "@openpassword/core";
export { parseSignInWith, providerId, templateFor, type ItemTemplate, type SignInSpec, type TemplateField } from "./item-input.ts";
export type { Field, Item, Section, Vault, VaultPermission, CategoryId, FieldType, Website, FileRef, PasskeyData, UserInfo, AccountInfo } from "@openpassword/core";
