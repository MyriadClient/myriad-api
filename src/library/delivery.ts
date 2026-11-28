/*
 * Invite-only delivery: a release's jar sealed for one player, and the leases that open it.
 *
 * The jar is encrypted (AES-256-GCM) with a content key made for that player and release, bound to both. The game keeps
 * only the sealed bytes. A lease, signed with the lease key, carries the content key wrapped under a key derived from
 * the player's session token, and an expiry: the game loads the addon only with a lease in date, and gets a new one
 * only while the player holds a grant. This keeps the plain jar out of the mods folder and makes a revoked grant
 * count; it doesn't stop a determined player copying what runs on their own machine.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import {
	type Delivery, type Lease, leaseBytes, leaseCertBytes, leaseKeyAad, privateKey, sealedAad, type Sig, signer, signWith,
} from "./statements.ts";

/** How long a lease lasts, in seconds: how long the addon keeps loading with no network, or after a grant is revoked. */
export const LEASE_LIFE = 7 * 24 * 3600;
const MAGIC = Buffer.from("MYRS1", "ascii");
const INFO = Buffer.from("myriad-library-lease:1", "ascii");

export interface LeaseSigner {
	key: ReturnType<typeof privateKey>;
	cert: { key: string; role: "lease"; notAfter: number; signatures: Sig[] };
}

/** The lease key with its certificate, or undefined when either is missing or a root key didn't sign the certificate. */
export function leaseSigner(keyText: string | undefined, certJson: string | undefined, roots: string[]): LeaseSigner | undefined {
	if (!keyText || !certJson) return undefined;
	try {
		const key = privateKey(keyText);
		const c = JSON.parse(certJson) as { notAfter?: unknown; signatures?: unknown };
		const notAfter = Number(c.notAfter);
		if (!signer(leaseCertBytes(key.publicText, notAfter), c.signatures, roots)) return undefined;
		const signatures = (c.signatures as Sig[]).slice(0, 8).map(s => ({ key: String(s.key), sig: String(s.sig) }));
		return { key, cert: { key: key.publicText, role: "lease", notAfter, signatures } };
	} catch {
		return undefined;
	}
}

function gcm(key: Buffer, plain: Buffer, aad: Buffer): Buffer {
	const nonce = randomBytes(12);
	const c = createCipheriv("aes-256-gcm", key, nonce);
	c.setAAD(aad);
	return Buffer.concat([nonce, c.update(plain), c.final(), c.getAuthTag()]);
}

function ungcm(key: Buffer, sealed: Buffer, aad: Buffer): Buffer {
	const d = createDecipheriv("aes-256-gcm", key, sealed.subarray(0, 12));
	d.setAAD(aad);
	d.setAuthTag(sealed.subarray(sealed.length - 16));
	return Buffer.concat([d.update(sealed.subarray(12, sealed.length - 16)), d.final()]);
}

export function newContentKey(): Buffer {
	return randomBytes(32);
}

/** `MYRS1`, a nonce, then the jar encrypted and authenticated for this release and player. */
export function sealJar(jar: Buffer, contentKey: Buffer, d: Delivery): Buffer {
	return Buffer.concat([MAGIC, gcm(contentKey, jar, sealedAad(d))]);
}

/** The jar back out of its sealed form; throws unless everything matches. (The game's side of it; here for the tests.) */
export function openSealed(sealed: Buffer, contentKey: Buffer, d: Delivery): Buffer {
	if (!sealed.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error("not a sealed jar");
	return ungcm(contentKey, sealed.subarray(MAGIC.length), sealedAad(d));
}

function wrappingKey(token: string, salt: Buffer): Buffer {
	return Buffer.from(hkdfSync("sha256", Buffer.from(token, "ascii"), salt, INFO, 32));
}

/** A signed lease on `d` for the session `token` belongs to, from `issued` (unix seconds) for a week or until the certificate ends. */
export function issueLease(by: LeaseSigner, d: Delivery, size: number, contentKey: Buffer, token: string, issued: number): { lease: Lease; signatures: Sig[]; cert: LeaseSigner["cert"] } {
	const salt = randomBytes(16);
	const lease: Lease = {
		...d, size, issued, expires: Math.min(issued + LEASE_LIFE, by.cert.notAfter),
		salt: salt.toString("base64url"), key: gcm(wrappingKey(token, salt), contentKey, leaseKeyAad(d)).toString("base64url"),
	};
	return { lease, signatures: [signWith(by.key, leaseBytes(lease))], cert: by.cert };
}

/** The content key out of a lease, with the session token it was issued to; throws otherwise. (For the tests.) */
export function unwrapLease(lease: Lease, token: string): Buffer {
	return ungcm(wrappingKey(token, Buffer.from(lease.salt, "base64url")), Buffer.from(lease.key, "base64url"), leaseKeyAad(lease));
}
