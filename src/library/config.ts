import type { GitHubConfig } from "./github.ts";
import { ROOT_KEYS } from "./rules.ts";

/**
 * The Library's settings. Every part is off until its settings are given, so the API runs as before without them:
 * no index key, no index; no webhook secret, no webhooks; no tokens, no builder or maintainer routes. Tokens are given
 * as SHA-256 hashes (hex), so the server never holds them.
 */
export interface LibraryConfig {
	/** `ed25519-private:...`: signs the index. */
	indexKey?: string;
	/** `ed25519-private:...`: signs leases on invite-only addons, and nothing else. No key or certificate, no invite-only delivery. */
	leaseKey?: string;
	/** The lease key's certificate from a root key, as JSON: `{"notAfter": <unix seconds>, "signatures": [{"key", "sig"}]}`. */
	leaseCert?: string;
	/** 64 hex digits: encrypts invite-only jars and players' content keys where they're stored. No key, no invite-only jars kept or handed out. */
	storageKey?: string;
	/** The previous storage key while changing it: its values still open and are sealed again under the new one at start. */
	storageKeyOld?: string;
	/** The developer dashboard's GitHub OAuth app (a separate app, no repository access). No app, no dashboard sign-in. */
	githubOAuth?: { clientId: string; clientSecret: string };
	/** Where the dashboard is (default https://myriadclient.dev): the only origin its credentialed routes answer. */
	dashboardOrigin?: string;
	/** This API's public origin (default https://api.myriadclient.dev): developers' signed requests must name it. */
	apiOrigin?: string;
	adminTokenSha256?: string;
	builderOpenTokenSha256?: string;
	builderClosedTokenSha256?: string;
	webhookSecret?: string;
	github?: GitHubConfig;
	builderOpenRepo: string;
	builderClosedRepo: string;
	/** GitHub's number for the MyriadClient organisation: its repositories may use Myriad's reserved ids. */
	myriadOwnerId: number;
	deployHook?: string;
	deployToken?: string;
	rootKeys: string[];
	/** Releases one installation may submit per day. */
	submissionsPerDay: number;
}

const HEX64 = /^[0-9a-f]{64}$/;

export function libraryConfigFromEnv(env: NodeJS.ProcessEnv = process.env): LibraryConfig {
	const hash = (v: string | undefined) => (v && HEX64.test(v.trim().toLowerCase()) ? v.trim().toLowerCase() : undefined);
	const pem = (v: string | undefined) => v?.replace(/\\n/g, "\n");
	const dAppId = env.GITHUB_DISPATCH_APP_ID, dKey = pem(env.GITHUB_DISPATCH_PRIVATE_KEY), dInst = Number(env.GITHUB_DISPATCH_INSTALLATION_ID);
	return {
		indexKey: env.LIBRARY_INDEX_KEY || undefined,
		leaseKey: env.LIBRARY_LEASE_KEY || undefined,
		leaseCert: env.LIBRARY_LEASE_CERT || undefined,
		storageKey: env.LIBRARY_STORAGE_KEY || undefined,
		storageKeyOld: env.LIBRARY_STORAGE_KEY_OLD || undefined,
		githubOAuth: env.GITHUB_OAUTH_CLIENT_ID && env.GITHUB_OAUTH_CLIENT_SECRET ? { clientId: env.GITHUB_OAUTH_CLIENT_ID, clientSecret: env.GITHUB_OAUTH_CLIENT_SECRET } : undefined,
		dashboardOrigin: env.LIBRARY_DASHBOARD_ORIGIN || undefined,
		adminTokenSha256: hash(env.LIBRARY_ADMIN_TOKEN_SHA256),
		builderOpenTokenSha256: hash(env.LIBRARY_BUILDER_OPEN_TOKEN_SHA256),
		builderClosedTokenSha256: hash(env.LIBRARY_BUILDER_CLOSED_TOKEN_SHA256),
		webhookSecret: env.GITHUB_WEBHOOK_SECRET || undefined,
		// Only the Dispatch App: the Library App's key lives in the private builder, never here.
		github: dAppId && dKey && Number.isSafeInteger(dInst) && dInst > 0 ? { dispatchAppId: dAppId, dispatchAppKey: dKey, dispatchInstallationId: dInst } : undefined,
		builderOpenRepo: env.LIBRARY_BUILDER_OPEN_REPO ?? "MyriadClient/myriad-builder",
		builderClosedRepo: env.LIBRARY_BUILDER_CLOSED_REPO ?? "MyriadClient/myriad-builder-private",
		myriadOwnerId: Number(env.MYRIAD_OWNER_ID) || 0,
		deployHook: env.WEBSITE_DEPLOY_HOOK || undefined,
		deployToken: env.WEBSITE_DEPLOY_TOKEN || undefined,
		rootKeys: ROOT_KEYS,
		submissionsPerDay: Number(env.LIBRARY_SUBMISSIONS_PER_DAY) || 20,
	};
}
