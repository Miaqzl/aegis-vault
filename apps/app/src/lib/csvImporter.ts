import type { AccountSecret, VaultServiceSecret } from './vaultStorage';

function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inQuotes) {
      if (ch === '"' && next === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(cell);
      cell = '';
    } else if (ch === '\n' || (ch === '\r' && next === '\n')) {
      if (ch === '\r') i++;
      row.push(cell);
      if (row.some((c) => c.trim().length > 0)) rows.push(row);
      row = [];
      cell = '';
    } else if (ch !== '\r') {
      cell += ch;
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    if (row.some((c) => c.trim().length > 0)) rows.push(row);
  }
  return rows;
}

function extractGroupKey(name: string, url: string): { key: string; title: string; cleanUrl: string } {
  const cleanUrl = url.trim();
  if (cleanUrl) {
    try {
      const u = new URL(cleanUrl.startsWith('http') ? cleanUrl : `https://${cleanUrl}`);
      const host = u.hostname.replace(/^www\./, '').toLowerCase();
      return {
        key: host,
        title: name.trim() || host,
        cleanUrl: u.origin,
      };
    } catch {
      // Fallback to name
    }
  }
  const fallback = name.trim() || '导入服务';
  return { key: fallback.toLowerCase(), title: fallback, cleanUrl };
}

/**
 * Parses Chrome / Edge / Bitwarden exported password CSV strictly in local memory
 * and automatically merges multiple accounts under the same website/domain into
 * a single Service -> Multi-Account entry.
 */
export function parseBrowserCsvToServices(csvText: string): VaultServiceSecret[] {
  const rows = parseCsvRows(csvText.replace(/^\uFEFF/, ''));
  if (rows.length < 2) return [];

  const header = rows[0].map((h) => h.trim().toLowerCase());
  const idxName = header.findIndex((h) => h === 'name' || h === 'title' || h === '标题');
  const idxUrl = header.findIndex((h) => h === 'url' || h === 'login_uri' || h === '网站');
  const idxUser = header.findIndex((h) => h === 'username' || h === 'login_username' || h === '用户名');
  const idxPass = header.findIndex((h) => h === 'password' || h === 'login_password' || h === '密码');
  const idxNote = header.findIndex((h) => h === 'note' || h === 'notes' || h === '备注');
  const idxTotp = header.findIndex((h) => h === 'login_totp' || h === 'totp');

  if (idxUser === -1 && idxPass === -1) {
    throw new Error('无法识别的 CSV 表头，请使用 Chrome / Edge / Bitwarden 导出的标准密码 CSV');
  }

  const now = Date.now();
  const grouped = new Map<string, VaultServiceSecret>();

  for (let i = 1; i < rows.length; i++) {
    const r = rows[i];
    const name = idxName >= 0 ? (r[idxName] ?? '') : '';
    const url = idxUrl >= 0 ? (r[idxUrl] ?? '') : '';
    const username = idxUser >= 0 ? (r[idxUser] ?? '').trim() : '';
    const password = idxPass >= 0 ? (r[idxPass] ?? '') : '';
    const notes = idxNote >= 0 ? (r[idxNote] ?? '') : '';
    const totpSecret = idxTotp >= 0 ? (r[idxTotp] ?? '').trim() : '';

    if (!username && !password) continue;

    const { key, title, cleanUrl } = extractGroupKey(name, url);
    let svc = grouped.get(key);
    if (!svc) {
      svc = {
        id: crypto.randomUUID(),
        category: 'login',
        title,
        url: cleanUrl,
        favorite: false,
        accounts: [],
        updatedAt: now,
      };
      grouped.set(key, svc);
    }

    const acc: AccountSecret = {
      id: crypto.randomUUID(),
      label: svc.accounts.length === 0 ? '主力号' : `账户 ${svc.accounts.length + 1}`,
      username,
      password,
      totpSecret,
      notes,
      customFields: [],
      passwordHistory: [],
      updatedAt: now,
    };
    svc.accounts.push(acc);
  }

  return Array.from(grouped.values());
}
