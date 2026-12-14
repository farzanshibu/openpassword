// Types of s3.mjs, for the web app.

export interface S3Config {
  endpoint: string;
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  pathStyle: boolean;
  prefix: string;
}

export declare const OWNER_OBJECT: string;
export declare function ownerMarker(serverSecret: Buffer): string;
export declare function uriEncode(s: string): string;
export declare function s3ConfigFromEnv(env?: Record<string, string | undefined>): S3Config | null;
export declare function signRequest(o: {
  method: string;
  url: URL;
  headers?: Record<string, string>;
  payloadHash: string;
  accessKeyId: string;
  secretAccessKey: string;
  region: string;
  service?: string;
  date?: Date;
}): Record<string, string>;

export declare class S3Error extends Error {
  status: number;
  code: string;
}

export interface S3Client {
  config: S3Config;
  describe(): string;
  put(name: string, body: Uint8Array): Promise<void>;
  get(name: string): Promise<{ size: number; body: ReadableStream<Uint8Array> } | null>;
  head(name: string): Promise<{ size: number } | null>;
  delete(name: string): Promise<void>;
  list(): AsyncGenerator<{ name: string; size: number; lastModified: number }>;
}

export declare function createS3(config: S3Config): S3Client;
