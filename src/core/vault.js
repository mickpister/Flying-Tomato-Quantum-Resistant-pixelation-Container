// Storage vault: keeps certificates and their passphrase-encrypted private
// keys in the browser's localStorage. Private keys are only ever stored in
// sealed (scrypt + XChaCha20-Poly1305) form; the passphrase is never stored.

const KEY = 'ftq.vault.v1';

export function listVault() {
  try {
    return JSON.parse(localStorage.getItem(KEY) || '[]');
  } catch {
    return [];
  }
}

export function saveToVault(certificate, privateKey) {
  const items = listVault().filter((i) => i.fingerprint !== certificate.fingerprint);
  items.unshift({
    fingerprint: certificate.fingerprint,
    name: certificate.certificate.subject.commonName,
    organization: certificate.certificate.subject.organization,
    savedAt: new Date().toISOString(),
    certificate,
    privateKey,
  });
  localStorage.setItem(KEY, JSON.stringify(items));
  return items;
}

export function removeFromVault(fingerprint) {
  const items = listVault().filter((i) => i.fingerprint !== fingerprint);
  localStorage.setItem(KEY, JSON.stringify(items));
  return items;
}

export function getVaultItem(fingerprint) {
  return listVault().find((i) => i.fingerprint === fingerprint) || null;
}
