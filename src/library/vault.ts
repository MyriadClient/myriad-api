/*
 * The storage key: invite-only jars and players' content keys are kept encrypted with it, so the database file or a
 * backup on its own holds nothing usable. The key lives only in the API's environment (`LIBRARY_STORAGE_KEY`), never in
 * the database. Whoever controls the running API can still read everything (it has to seal jars for players); this
 * only covers the stored copies.
 *
 * Each value is `MYRV1 | key id (8) | nonce (12) | AES-256-GCM(value) | tag (16)`, authenticated together with what it
 * is (a jar of this release, this player's key of this release), so a value moved to another row doesn't open there.
 * `LIBRARY_STORAGE_KEY_OLD` lets the key change: values under the old key still open, and are sealed again under the
 * new one when the API starts.
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

const MAGIC = Buffer.from("MYRV1", "ascii");
const HEAD = MAGIC.length + 8 + 12;
const HEX64 = /^[0-9a-f]{64}$/;

export interface Vault {
	/** The value encrypted under the current key, bound to `aad`. */
	seal(plain: Buffer, aad: string): Buffer;
	/** The value back; throws unless it was sealed by a key this vault holds, for this same `aad`. */
	open(sealed: Buffer, aad: string): Buffer;
	/** Whether `sealed` (or just its first 13 bytes) is under the current key (false for an old key's, or a plain value). */
	current(sealed: Buffer): boolean;
	/** Whether `LIBRARY_STORAGE_KEY_OLD` was given but isn't a key (so values under the old key won't open). */
	oldMalformed: boolean;
}

function idOf(key: Buffer): Buffer {
	return createHash("sha256").update("myriad-library-storage-id:1\n").update(key).digest().subarray(0, 8);
}

function keyOf(text: string | undefined): Buffer | undefined {
	const t = text?.trim().toLowerCase();
	return t && HEX64.test(t) ? Buffer.from(t, "hex") : undefined;
}

/** A vault from the key's hex (64 digits) and, while changing keys, the old one's; undefined when the key is missing or malformed. */
export function vaultFrom(keyText: string | undefined, oldText?: string): Vault | undefined {
	const key = keyOf(keyText);
	if (!key) return undefined;
	const id = idOf(key);
	const keys = new Map<string, Buffer>([[id.toString("hex"), key]]);
	const old = keyOf(oldText);
	if (old && !old.equals(key)) keys.set(idOf(old).toString("hex"), old);
	return {
		seal(plain, aad) {
			const nonce = randomBytes(12);
			const c = createCipheriv("aes-256-gcm", key, nonce);
			c.setAAD(Buffer.from(aad, "utf8"));
			return Buffer.concat([MAGIC, id, nonce, c.update(plain), c.final(), c.getAuthTag()]);
		},
		open(sealed, aad) {
			if (sealed.length < HEAD + 16 || !sealed.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error("not a stored value");
			const k = keys.get(sealed.subarray(MAGIC.length, MAGIC.length + 8).toString("hex"));
			if (!k) throw new Error("stored under a key this API doesn't hold");
			const d = createDecipheriv("aes-256-gcm", k, sealed.subarray(MAGIC.length + 8, HEAD));
			d.setAAD(Buffer.from(aad, "utf8"));
			d.setAuthTag(sealed.subarray(sealed.length - 16));
			return Buffer.concat([d.update(sealed.subarray(HEAD, sealed.length - 16)), d.final()]);
		},
		current(sealed) {
			return sealed.length >= MAGIC.length + 8 && sealed.subarray(0, MAGIC.length).equals(MAGIC) && sealed.subarray(MAGIC.length, MAGIC.length + 8).equals(id);
		},
		oldMalformed: !!oldText?.trim() && !old,
	};
}

/** Whether a stored value is in the vault's form at all (rather than a plain jar from before the storage key). */
export function isStored(b: Buffer): boolean {
	return b.length >= HEAD + 16 && b.subarray(0, MAGIC.length).equals(MAGIC);
}

/** What a stored jar is: this release, with this hash. */
export const jarAad = (listingId: string, version: string, sha256: string) => `myriad-library-storage:1\njar\n${listingId}\n${version}\n${sha256}\n`;

/** What a stored content key is: this player's copy of this release. */
export const contentKeyAad = (listingId: string, version: string, uuid: string) => `myriad-library-storage:1\ncontent-key\n${listingId}\n${version}\n${uuid}\n`;
