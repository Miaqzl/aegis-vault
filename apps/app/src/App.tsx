import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Cloud,
  Copy,
  CreditCard,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileText,
  History,
  KeyRound,
  Keyboard,
  Lock,
  Moon,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Star,
  Sun,
  Trash2,
  Unlock,
  Upload,
  UserPlus,
  Users,
} from 'lucide-react';
import {
  combineShamirShares,
  evaluatePasswordStrength,
  generatePassword,
  generateSecretKey,
  generateTotp,
} from '@aegis/crypto-core';
import { getBrandVisual } from './lib/brandThemes';
import { checkPasswordBreachCount, type BreachHit } from './lib/breachCheck';
import { ShamirPanel } from './components/ShamirPanel';
import {
  copyAccountFieldDirect,
  copySecretProtected,
  dpapiClearSecretKey,
  dpapiExportSecretKey,
  dpapiHasSecretKey,
  encryptEnvelopeSession,
  getSecurityShieldStatus,
  isTauriRuntime,
  lockCryptoSession,
  unlockCryptoSession,
  type SecurityShieldStatus,
} from './lib/nativeBridge';
import { parseBrowserCsvToServices } from './lib/csvImporter';
import {
  buildColdBackupBundle,
  buildServiceSummariesSession,
  changeMasterPasswordAndSync,
  createCanaryEnvelopeSession,
  decryptServiceJITSession,
  generateSaltB64,
  loadEncryptedRecords,
  loadVaultMeta,
  purgeCloudTombstones,
  restoreFromCloudflareServer,
  saveEncryptedRecords,
  saveVaultMeta,
  shredDeletedEnvelopeSession,
  syncWithZeroKnowledgeServer,
  verifyCanaryEnvelopeSession,
  type AccountSecret,
  type ColdBackupBundle,
  type CustomField,
  type ItemCategory,
  type PasswordHistoryEntry,
  type StoredEncryptedRecord,
  type VaultMeta,
  type VaultServiceSecret,
  type VaultServiceSummary,
} from './lib/vaultStorage';
import { SecureKeypad } from './components/SecureKeypad';
import { FormField } from './components/FormField';

type NavTab = 'all' | 'favorites' | 'login' | 'card' | 'note' | 'trash' | 'shield' | 'generator';

const STRENGTH_LABELS = ['极弱', '较弱', '一般', '强', '极强'] as const;

interface ServiceEditForm {
  id: string | null;
  category: ItemCategory;
  title: string;
  url: string;
  favorite: boolean;
  accountId: string;
  label: string;
  username: string;
  password: string;
  originalPassword: string;
  totpSecret: string;
  notes: string;
  customFields: CustomField[];
  passwordHistory: PasswordHistoryEntry[];
}

function createEmptyForm(existingService?: VaultServiceSummary): ServiceEditForm {
  return {
    id: existingService?.id ?? null,
    category: existingService?.category ?? 'login',
    title: existingService?.title ?? '',
    url: existingService?.url ?? '',
    favorite: existingService?.favorite ?? false,
    accountId: crypto.randomUUID(),
    label: existingService ? `备用号 ${existingService.accounts.length + 1}` : '主力号',
    username: '',
    password: '',
    originalPassword: '',
    totpSecret: '',
    notes: '',
    customFields: [],
    passwordHistory: [],
  };
}

export const App: React.FC = () => {
  const [theme, setTheme] = useState<'light' | 'dark'>('light');
  const [meta, setMeta] = useState<VaultMeta | null>(() => loadVaultMeta());
  const [unlocked, setUnlocked] = useState(false);
  const [privacyBlurred, setPrivacyBlurred] = useState(false);

  // Auth form states (ZERO encryption keys ever stored in JS state when running in Windows .exe!)
  const [setupMode, setSetupMode] = useState<'create' | 'restore'>('create');
  const [email, setEmail] = useState(() => loadVaultMeta()?.email ?? '');
  const [masterPassword, setMasterPassword] = useState('');
  const [secretKey, setSecretKey] = useState(() => (loadVaultMeta() ? '' : generateSecretKey()));
  const [serverUrl, setServerUrl] = useState(
    () => loadVaultMeta()?.serverUrl ?? 'https://your-aegis-sync.workers.dev'
  );
  const [autoSync, setAutoSync] = useState(() => loadVaultMeta()?.autoSync ?? true);
  const [saveDpapi, setSaveDpapi] = useState(() => isTauriRuntime());
  const [hasDpapiKey, setHasDpapiKey] = useState(false);
  const [manualSkOverride, setManualSkOverride] = useState(false);
  const [showKeypad, setShowKeypad] = useState(false);
  const [showEditKeypad, setShowEditKeypad] = useState(false);
  const [authError, setAuthError] = useState('');
  const [authBusy, setAuthBusy] = useState(false);

  // Re-key state
  const [rekeyNewPw, setRekeyNewPw] = useState('');
  const [rekeyManualSk, setRekeyManualSk] = useState('');
  const [rekeyBusy, setRekeyBusy] = useState(false);

  // Vault state: ONLY sanitized summaries in list state (ZERO plaintext passwords resident in RAM!)
  const [records, setRecords] = useState<StoredEncryptedRecord[]>([]);
  const [services, setServices] = useState<VaultServiceSummary[]>([]);
  const [activeTab, setActiveTab] = useState<NavTab>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedServiceId, setSelectedServiceId] = useState<string | null>(null);
  const [selectedAccountId, setSelectedAccountId] = useState<string | null>(null);

  // Just-In-Time ephemeral decrypted secret (auto-wiped after 15s or on item switch/unfocus!)
  const [jitRevealed, setJitRevealed] = useState<{
    accountId: string;
    password: string;
    totpSecret: string;
    notes: string;
    customFields: CustomField[];
    passwordHistory: PasswordHistoryEntry[];
    expiresAt: number;
  } | null>(null);

  const [editing, setEditing] = useState(false);
  const [form, setForm] = useState<ServiceEditForm>(() => createEmptyForm());

  // File inputs & search ref
  const csvInputRef = useRef<HTMLInputElement | null>(null);
  const backupInputRef = useRef<HTMLInputElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const privacyRestoreBtnRef = useRef<HTMLButtonElement | null>(null);
  const prevFocusedElRef = useRef<HTMLElement | null>(null);
  const wasPrivacyBlurredRef = useRef(false);

  // Breach check (k-Anonymity) & Shamir restore helper states
  const [breachBusy, setBreachBusy] = useState(false);
  const [breachHits, setBreachHits] = useState<BreachHit[] | null>(null);
  const [restoreShardA, setRestoreShardA] = useState('');
  const [restoreShardB, setRestoreShardB] = useState('');

  // Security shield & tools
  const [shield, setShield] = useState<SecurityShieldStatus | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [nowTick, setNowTick] = useState(() => Date.now());

  // Generator state
  const [genLen, setGenLen] = useState(20);
  const [genUpper, setGenUpper] = useState(true);
  const [genLower, setGenLower] = useState(true);
  const [genNum, setGenNum] = useState(true);
  const [genSym, setGenSym] = useState(true);
  const [genPreview, setGenPreview] = useState(() =>
    generatePassword({ length: 20, uppercase: true, lowercase: true, numbers: true, symbols: true })
  );

  const showToastMsg = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => {
      setToast((curr) => (curr === msg ? null : curr));
    }, 3000);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    getSecurityShieldStatus().then(setShield);
    dpapiHasSecretKey().then(setHasDpapiKey);
  }, []);

  // 1s ticker for TOTP & JIT 15s auto-wipe countdown
  useEffect(() => {
    if (!unlocked) return;
    const id = window.setInterval(() => {
      const now = Date.now();
      setNowTick(now);
      setJitRevealed((curr) => (curr && curr.expiresAt <= now ? null : curr));
    }, 1000);
    return () => window.clearInterval(id);
  }, [unlocked]);

  // Privacy Blur Curtain when window loses focus
  useEffect(() => {
    if (!unlocked) return;
    const saveFocusedElement = () => {
      if (wasPrivacyBlurredRef.current || prevFocusedElRef.current) return;
      const activeEl = document.activeElement;
      if (
        activeEl instanceof HTMLElement &&
        activeEl !== document.body &&
        activeEl !== document.documentElement
      ) {
        prevFocusedElRef.current = activeEl;
      }
    };
    const onBlur = () => {
      saveFocusedElement();
      setPrivacyBlurred(true);
      setJitRevealed(null);
    };
    const onFocus = () => setPrivacyBlurred(false);
    const onVis = () => {
      if (document.hidden) {
        saveFocusedElement();
        setPrivacyBlurred(true);
        setJitRevealed(null);
      } else {
        setPrivacyBlurred(false);
      }
    };
    window.addEventListener('blur', onBlur);
    window.addEventListener('focus', onFocus);
    document.addEventListener('visibilitychange', onVis);
    return () => {
      window.removeEventListener('blur', onBlur);
      window.removeEventListener('focus', onFocus);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [unlocked]);

  // Manage focus when privacy curtain opens or closes
  useEffect(() => {
    if (privacyBlurred) {
      wasPrivacyBlurredRef.current = true;
      privacyRestoreBtnRef.current?.focus();
    } else if (wasPrivacyBlurredRef.current) {
      wasPrivacyBlurredRef.current = false;
      const prevEl = prevFocusedElRef.current;
      prevFocusedElRef.current = null;
      if (unlocked) {
        if (prevEl && prevEl.isConnected && !prevEl.hasAttribute('disabled')) {
          prevEl.focus();
        } else {
          searchInputRef.current?.focus();
        }
      }
    }
  }, [privacyBlurred, unlocked]);

  const lockVault = useCallback(async () => {
    await lockCryptoSession();
    setServices([]);
    setSelectedServiceId(null);
    setSelectedAccountId(null);
    setJitRevealed(null);
    setEditing(false);
    setMasterPassword('');
    setUnlocked(false);
    setPrivacyBlurred(false);
    showToastMsg('🔒 已擦除 Rust 物理内存密钥并锁定密码库');
  }, [showToastMsg]);

  // Auto-lock after 5 minutes of inactivity
  useEffect(() => {
    if (!unlocked) return;
    let timer = window.setTimeout(() => {
      lockVault();
    }, 5 * 60 * 1000);
    const resetTimer = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        lockVault();
      }, 5 * 60 * 1000);
    };
    const onKey = (e: KeyboardEvent) => {
      resetTimer();
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        lockVault();
      }
    };
    window.addEventListener('pointerdown', resetTimer);
    window.addEventListener('keydown', onKey);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('pointerdown', resetTimer);
      window.removeEventListener('keydown', onKey);
    };
  }, [unlocked, lockVault]);

  const runSilentAutoSync = useCallback(
    async (activeMeta: VaultMeta, nextRecords: StoredEncryptedRecord[]) => {
      if (!activeMeta.autoSync) return;
      try {
        const res = await syncWithZeroKnowledgeServer(activeMeta, nextRecords);
        setMeta(res.meta);
        setRecords(res.records);
        if (res.changed) {
          setServices(await buildServiceSummariesSession(res.records));
        }
      } catch {
        // Silent failure offline; local encrypted cache is already safe
      }
    },
    []
  );

  const handleSetupOrUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError('');
    if (!masterPassword || masterPassword.length < 8) {
      setAuthError('主密码至少需要 8 位字符');
      return;
    }

    const usingDpapiUnlock = Boolean(meta && hasDpapiKey && !manualSkOverride);
    if (!usingDpapiUnlock && !secretKey.trim()) {
      setAuthError('请输入本地 256-bit Secret Key');
      return;
    }

    setAuthBusy(true);
    await new Promise((r) => setTimeout(r, 35));

    try {
      if (!meta) {
        if (!email.trim()) {
          setAuthError('请输入邮箱或账号标识');
          setAuthBusy(false);
          return;
        }
        if (setupMode === 'restore') {
          const restored = await restoreFromCloudflareServer(
            email,
            serverUrl.trim() || 'https://your-aegis-sync.workers.dev',
            masterPassword,
            secretKey,
            saveDpapi
          );
          setMeta(restored.meta);
          setAutoSync(restored.meta.autoSync ?? true);
          setRecords(restored.records);
          const summaries = await buildServiceSummariesSession(restored.records);
          setServices(summaries);
          const firstSvc = summaries[0] ?? null;
          setSelectedServiceId(firstSvc?.id ?? null);
          setSelectedAccountId(firstSvc?.accounts[0]?.id ?? null);
          setHasDpapiKey(await dpapiHasSecretKey());
          setUnlocked(true);
          setMasterPassword('');
          setSecretKey('');
          showToastMsg(`☁️ 已从 Cloudflare 云端安全恢复 ${summaries.length} 个服务`);
        } else {
          const saltB64 = generateSaltB64();
          await unlockCryptoSession({
            masterPassword,
            secretKey,
            saltB64,
            saveSecretKeyDpapi: saveDpapi,
          });
          const canaryEnvelope = await createCanaryEnvelopeSession();
          const newMeta: VaultMeta = {
            email: email.trim().toLowerCase(),
            saltB64,
            serverUrl: serverUrl.trim() || 'https://your-aegis-sync.workers.dev',
            autoSync: true,
            lastPullSince: 0,
            canaryEnvelope,
          };
          saveVaultMeta(newMeta);
          setMeta(newMeta);
          setAutoSync(true);
          setRecords([]);
          setServices([]);
          setHasDpapiKey(await dpapiHasSecretKey());
          setUnlocked(true);
          setMasterPassword('');
          setSecretKey('');
          showToastMsg('✅ 零知识保险库已初始化（密钥已锁死在 Rust 物理内存中）');
        }
      } else {
        await unlockCryptoSession({
          masterPassword,
          secretKey: usingDpapiUnlock ? undefined : secretKey,
          saltB64: meta.saltB64,
          useDpapi: usingDpapiUnlock,
          saveSecretKeyDpapi: !usingDpapiUnlock && saveDpapi,
        });
        const ok = await verifyCanaryEnvelopeSession(meta);
        if (!ok) {
          await lockCryptoSession();
          setAuthError('主密码或 Secret Key 不正确，本地验证失败');
          setAuthBusy(false);
          return;
        }
        const encRecs = loadEncryptedRecords();
        const summaries = await buildServiceSummariesSession(encRecs);
        setRecords(encRecs);
        setServices(summaries);
        const firstSvc = summaries[0] ?? null;
        setSelectedServiceId(firstSvc?.id ?? null);
        setSelectedAccountId(firstSvc?.accounts[0]?.id ?? null);
        setHasDpapiKey(await dpapiHasSecretKey());
        setUnlocked(true);
        setMasterPassword('');
        setSecretKey('');
        showToastMsg('🔓 已解锁（密钥仅驻留 Rust 加密内存页）');
        runSilentAutoSync(meta, encRecs);
      }
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : '解锁失败');
    } finally {
      setAuthBusy(false);
    }
  };

  const downloadEmergencyKit = (skOverride?: string) => {
    const sk = skOverride ?? secretKey;
    if (!sk) {
      showToastMsg('请先在安全中心通过 DPAPI 导出恢复卡');
      return;
    }
    const text = [
      '================ AegisVault 紧急恢复卡 ================',
      `账号标识: ${email || meta?.email || '(未填写)'}`,
      `256-bit Secret Key: ${sk}`,
      '算法套件: Argon2id + HKDF-SHA-512 + XChaCha20-Poly1305 + CustomMix + AES-256-GCM',
      '',
      '重要提示：',
      '1. 此 Secret Key 永远不会上传到服务器，请离线妥善打印或备份。',
      '2. 丢失主密码或 Secret Key 将无法恢复数据（真正的零知识保护）。',
      '======================================================',
    ].join('\n');
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'AegisVault-Emergency-Kit.txt';
    a.click();
    URL.revokeObjectURL(url);
    showToastMsg('📄 紧急恢复卡已下载');
  };

  const handleExportDpapiKit = async () => {
    try {
      const sk = await dpapiExportSecretKey();
      downloadEmergencyKit(sk);
    } catch (err) {
      showToastMsg(err instanceof Error ? err.message : '导出失败');
    }
  };

  const handleClearDpapi = async () => {
    await dpapiClearSecretKey();
    setHasDpapiKey(false);
    showToastMsg('🧹 已粉碎清除本机 DPAPI 托管的 Secret Key');
  };

  const activeServices = useMemo(() => services.filter((s) => !s.trashedAt), [services]);
  const trashedServices = useMemo(() => services.filter((s) => Boolean(s.trashedAt)), [services]);

  // Smart search across service title, URL, AND all sub-account labels/usernames
  const filteredServices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const pool = activeTab === 'trash' ? trashedServices : activeServices;
    return pool.filter((svc) => {
      if (activeTab === 'favorites' && !svc.favorite) return false;
      if ((activeTab === 'login' || activeTab === 'card' || activeTab === 'note') && svc.category !== activeTab) {
        return false;
      }
      if (!q) return true;
      return (
        svc.title.toLowerCase().includes(q) ||
        svc.url.toLowerCase().includes(q) ||
        svc.accounts.some(
          (a) => a.label.toLowerCase().includes(q) || a.username.toLowerCase().includes(q)
        )
      );
    });
  }, [activeServices, trashedServices, activeTab, searchQuery]);

  const selectedService = useMemo(
    () => services.find((s) => s.id === selectedServiceId) ?? null,
    [services, selectedServiceId]
  );

  const selectedAccount = useMemo(() => {
    if (!selectedService) return null;
    return (
      selectedService.accounts.find((a) => a.id === selectedAccountId) ??
      selectedService.accounts[0] ??
      null
    );
  }, [selectedService, selectedAccountId]);

  const totalAccountCount = useMemo(
    () => activeServices.reduce((sum, s) => sum + s.accounts.length, 0),
    [activeServices]
  );

  // Global keyboard shortcuts: Ctrl+K search, ArrowUp/Down list nav, Ctrl+Shift+C silent Rust copy
  useEffect(() => {
    if (!unlocked || privacyBlurred) return;
    const onShortcut = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inInput = target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT');

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (activeTab === 'shield' || activeTab === 'generator') setActiveTab('all');
        setTimeout(() => searchInputRef.current?.focus(), 20);
        return;
      }

      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'c') {
        if (selectedService && selectedAccount && !editing) {
          e.preventDefault();
          const rec = records.find((r) => r.itemId === selectedService.id && !r.deleted);
          if (rec) {
            copyAccountFieldDirect(rec.envelope, rec.itemId, selectedAccount.id, 'password', 20)
              .then(() => showToastMsg('⚡ 快捷键已触发 Rust 直写复制密码（20秒后自毁）'))
              .catch(() => {});
          }
        }
        return;
      }

      if (!inInput && !editing && (e.key === 'ArrowDown' || e.key === 'ArrowUp') && filteredServices.length > 0) {
        e.preventDefault();
        const curIdx = filteredServices.findIndex((s) => s.id === selectedServiceId);
        const nextIdx =
          e.key === 'ArrowDown'
            ? (curIdx + 1) % filteredServices.length
            : (curIdx - 1 + filteredServices.length) % filteredServices.length;
        const nextSvc = filteredServices[nextIdx];
        if (nextSvc) {
          setSelectedServiceId(nextSvc.id);
          setSelectedAccountId(nextSvc.accounts[0]?.id ?? null);
          setJitRevealed(null);
        }
      }
    };
    window.addEventListener('keydown', onShortcut);
    return () => window.removeEventListener('keydown', onShortcut);
  }, [unlocked, privacyBlurred, activeTab, editing, filteredServices, selectedServiceId, selectedService, selectedAccount, records, showToastMsg]);

  const handleJitReveal = async () => {
    if (!selectedService || !selectedAccount) return;
    if (jitRevealed && jitRevealed.accountId === selectedAccount.id) {
      setJitRevealed(null);
      return;
    }
    const fullSvc = await decryptServiceJITSession(records, selectedService.id);
    const acc = fullSvc?.accounts.find((a) => a.id === selectedAccount.id);
    if (!acc) return;
    setJitRevealed({
      accountId: acc.id,
      password: acc.password,
      totpSecret: acc.totpSecret,
      notes: acc.notes,
      customFields: acc.customFields ?? [],
      passwordHistory: acc.passwordHistory ?? [],
      expiresAt: Date.now() + 15_000,
    });
  };

  const handleJitCopyField = async (field: 'password' | 'totp' | 'username') => {
    if (!selectedService || !selectedAccount) return;
    const rec = records.find((r) => r.itemId === selectedService.id && !r.deleted);
    if (!rec) return;
    try {
      if (field === 'password' || field === 'username') {
        await copyAccountFieldDirect(rec.envelope, rec.itemId, selectedAccount.id, field, 20);
        showToastMsg(
          field === 'password'
            ? '🛡️ Rust 原生直写剪贴板（明文未进 JS 内存，20秒后自毁）'
            : '📋 已复制用户名（20秒后自动清空剪贴板）'
        );
      } else if (field === 'totp') {
        const fullSvc = await decryptServiceJITSession(records, selectedService.id);
        const acc = fullSvc?.accounts.find((a) => a.id === selectedAccount.id);
        if (acc?.totpSecret) {
          const code = generateTotp(acc.totpSecret, Date.now()).code;
          await copySecretProtected(code, 20);
          showToastMsg('🛡️ 已按需计算并复制 2FA 验证码（20秒后清空）');
        }
      }
    } catch (err) {
      showToastMsg(err instanceof Error ? err.message : '复制失败');
    }
  };

  const handleSaveForm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.title.trim()) return;

    const now = Date.now();
    const serviceId = form.id ?? crypto.randomUUID();
    const existingFull = form.id ? await decryptServiceJITSession(records, form.id) : null;

    // Record password history if password changed
    let nextHistory = [...form.passwordHistory];
    if (form.originalPassword && form.password && form.originalPassword !== form.password) {
      nextHistory = [{ password: form.originalPassword, changedAt: now }, ...nextHistory].slice(0, 5);
    }

    const updatedAccount: AccountSecret = {
      id: form.accountId,
      label: form.label.trim() || '默认账户',
      username: form.username.trim(),
      password: form.password,
      totpSecret: form.totpSecret.trim(),
      notes: form.notes,
      customFields: form.customFields.filter((f) => f.key.trim() || f.value.trim()),
      passwordHistory: nextHistory,
      updatedAt: now,
    };

    const nextAccounts = existingFull ? [...existingFull.accounts] : [];
    const accIdx = nextAccounts.findIndex((a) => a.id === updatedAccount.id);
    if (accIdx >= 0) nextAccounts[accIdx] = updatedAccount;
    else nextAccounts.push(updatedAccount);

    const nextService: VaultServiceSecret = {
      id: serviceId,
      category: form.category,
      title: form.title.trim(),
      url: form.url.trim(),
      favorite: form.favorite,
      accounts: nextAccounts,
      updatedAt: now,
    };

    const envelope = await encryptEnvelopeSession(nextService, serviceId);
    const nextRecords = [...records];
    const recIdx = nextRecords.findIndex((r) => r.itemId === serviceId);
    if (recIdx >= 0) {
      nextRecords[recIdx] = { ...nextRecords[recIdx], envelope, deleted: false, updatedAt: now };
    } else {
      nextRecords.push({ itemId: serviceId, envelope, revision: 0, deleted: false, updatedAt: now });
    }

    saveEncryptedRecords(nextRecords);
    setRecords(nextRecords);
    setServices(await buildServiceSummariesSession(nextRecords));
    setSelectedServiceId(serviceId);
    setSelectedAccountId(updatedAccount.id);
    setJitRevealed(null);
    setEditing(false);
    setForm(createEmptyForm()); // Immediately wipe form password from React state
    showToastMsg('🔐 已通过 Rust 三层加密保存');
    if (meta) runSilentAutoSync(meta, nextRecords);
  };

  const handleDeleteAccount = async (serviceId: string, accountId: string) => {
    const fullSvc = await decryptServiceJITSession(records, serviceId);
    if (!fullSvc) return;
    const now = Date.now();
    const remaining = fullSvc.accounts.filter((a) => a.id !== accountId);

    let nextRecords: StoredEncryptedRecord[];
    if (remaining.length === 0) {
      // Move service to Recently Deleted (Trash) first to prevent accidental loss
      const trashedSvc: VaultServiceSecret = { ...fullSvc, trashedAt: now, updatedAt: now };
      const envelope = await encryptEnvelopeSession(trashedSvc, serviceId);
      nextRecords = records.map((r) =>
        r.itemId === serviceId ? { ...r, envelope, updatedAt: now } : r
      );
    } else {
      const updatedSvc: VaultServiceSecret = { ...fullSvc, accounts: remaining, updatedAt: now };
      const envelope = await encryptEnvelopeSession(updatedSvc, serviceId);
      nextRecords = records.map((r) =>
        r.itemId === serviceId ? { ...r, envelope, updatedAt: now } : r
      );
    }

    saveEncryptedRecords(nextRecords);
    setRecords(nextRecords);
    const nextSummaries = await buildServiceSummariesSession(nextRecords);
    setServices(nextSummaries);
    setJitRevealed(null);

    if (remaining.length > 0) {
      setSelectedAccountId(remaining[0].id);
      showToastMsg('🗑️ 已删除该子账户');
    } else {
      const first = nextSummaries.find((s) => !s.trashedAt) ?? null;
      setSelectedServiceId(first?.id ?? null);
      setSelectedAccountId(first?.accounts[0]?.id ?? null);
      showToastMsg('🗑️ 已移入「最近删除」，可随时还原或彻底粉碎');
    }
    if (meta) runSilentAutoSync(meta, nextRecords);
  };

  const handleRestoreFromTrash = async (serviceId: string) => {
    const fullSvc = await decryptServiceJITSession(records, serviceId);
    if (!fullSvc) return;
    const now = Date.now();
    const restored: VaultServiceSecret = { ...fullSvc, trashedAt: undefined, updatedAt: now };
    const envelope = await encryptEnvelopeSession(restored, serviceId);
    const nextRecords = records.map((r) =>
      r.itemId === serviceId ? { ...r, envelope, updatedAt: now } : r
    );
    saveEncryptedRecords(nextRecords);
    setRecords(nextRecords);
    setServices(await buildServiceSummariesSession(nextRecords));
    setActiveTab('all');
    setSelectedServiceId(serviceId);
    showToastMsg('♻️ 已从最近删除还原该服务');
    if (meta) runSilentAutoSync(meta, nextRecords);
  };

  const handlePermanentShred = async (serviceId: string) => {
    const now = Date.now();
    const shredded = await shredDeletedEnvelopeSession(serviceId);
    const nextRecords = records.map((r) =>
      r.itemId === serviceId ? { ...r, envelope: shredded, deleted: true, updatedAt: now } : r
    );
    saveEncryptedRecords(nextRecords);
    setRecords(nextRecords);
    const nextSummaries = await buildServiceSummariesSession(nextRecords);
    setServices(nextSummaries);
    setSelectedServiceId(null);
    setJitRevealed(null);
    showToastMsg('🔥 已彻底粉碎原密文并永久销毁');
    if (meta) runSilentAutoSync(meta, nextRecords);
  };

  const handleRunBreachAudit = async () => {
    setBreachBusy(true);
    try {
      const rangeCache = new Map<string, string>();
      const hits: BreachHit[] = [];
      for (const svc of activeServices) {
        const full = await decryptServiceJITSession(records, svc.id);
        if (!full) continue;
        for (const acc of full.accounts) {
          if (!acc.password) continue;
          const pwnCount = await checkPasswordBreachCount(acc.password, rangeCache);
          if (pwnCount > 0) {
            hits.push({
              serviceId: svc.id,
              serviceTitle: svc.title,
              accountId: acc.id,
              accountLabel: acc.label,
              username: acc.username,
              pwnCount,
            });
          }
        }
      }
      setBreachHits(hits);
      showToastMsg(
        hits.length === 0
          ? '✅ 隐私体检完成：所有密码均未出现在已知历史拖库中！'
          : `⚠️ 发现 ${hits.length} 个密码曾出现在历史拖库中，建议立即更换`
      );
    } catch (err) {
      showToastMsg(`体检失败：${err instanceof Error ? err.message : '请检查网络连接'}`);
    } finally {
      setBreachBusy(false);
    }
  };

  const handleSync = async () => {
    if (!meta) return;
    setSyncing(true);
    try {
      const nextServerUrl = serverUrl.trim() || meta.serverUrl;
      const serverChanged = nextServerUrl.replace(/\/+$/, '') !== meta.serverUrl.replace(/\/+$/, '');
      const updatedMeta: VaultMeta = {
        ...meta,
        serverUrl: nextServerUrl,
        autoSync,
        lastPullSince: serverChanged ? 0 : meta.lastPullSince,
      };
      saveVaultMeta(updatedMeta);
      setMeta(updatedMeta);
      const res = await syncWithZeroKnowledgeServer(updatedMeta, records, { forceFullPull: serverChanged });
      setMeta(res.meta);
      setRecords(res.records);
      if (res.changed || serverChanged) {
        setServices(await buildServiceSummariesSession(res.records));
      }
      showToastMsg(`☁️ ${res.message}`);
    } catch (err) {
      showToastMsg(`同步失败：${err instanceof Error ? err.message : '请检查网络'}`);
    } finally {
      setSyncing(false);
    }
  };

  const handlePurgeCloud = async () => {
    if (!meta) return;
    setSyncing(true);
    try {
      const res = await purgeCloudTombstones(meta, records);
      setRecords(res.records);
      showToastMsg(`🧹 已从 Cloudflare D1 物理清理 ${res.purged} 条已删墓碑`);
    } catch (err) {
      showToastMsg(`清理失败：${err instanceof Error ? err.message : '请检查网络'}`);
    } finally {
      setSyncing(false);
    }
  };

  const handleRekeySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!meta) return;
    if (rekeyNewPw.length < 8) {
      showToastMsg('新主密码至少需要 8 位字符');
      return;
    }
    setRekeyBusy(true);
    try {
      const res = await changeMasterPasswordAndSync(
        meta,
        records,
        rekeyNewPw,
        hasDpapiKey ? undefined : rekeyManualSk
      );
      setMeta(res.meta);
      setRecords(res.records);
      setServices(await buildServiceSummariesSession(res.records));
      setRekeyNewPw('');
      setRekeyManualSk('');
      showToastMsg(
        res.cloudSynced
          ? '✅ 主密码已修改，全库已重加密并原子同步至 Cloudflare！'
          : '✅ 本地主密码已修改并完成全库重加密'
      );
    } catch (err) {
      showToastMsg(`修改失败：${err instanceof Error ? err.message : '未知错误'}`);
    } finally {
      setRekeyBusy(false);
    }
  };

  const handleExportColdBackup = () => {
    if (!meta) return;
    const bundle = buildColdBackupBundle(meta, records);
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisVault-Backup-${new Date().toISOString().slice(0, 10)}.aegis`;
    a.click();
    URL.revokeObjectURL(url);
    showToastMsg('💾 已导出三层加密离线冷备份 (.aegis)');
  };

  const handleImportColdBackup = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text()) as ColdBackupBundle;
      if (parsed.format !== 'aegis-cold-backup-v1' || !Array.isArray(parsed.records)) {
        throw new Error('无效的 .aegis 冷备份文件');
      }
      const merged = new Map<string, StoredEncryptedRecord>();
      for (const r of records) merged.set(r.itemId, r);
      for (const r of parsed.records) {
        if (!r.deleted) merged.set(r.itemId, r);
      }
      const nextRecords = Array.from(merged.values());
      saveEncryptedRecords(nextRecords);
      setRecords(nextRecords);
      const nextSummaries = await buildServiceSummariesSession(nextRecords);
      setServices(nextSummaries);
      showToastMsg(`📦 已导入冷备份，当前共 ${nextSummaries.length} 个加密服务`);
      if (meta) runSilentAutoSync(meta, nextRecords);
    } catch (err) {
      showToastMsg(`导入失败：${err instanceof Error ? err.message : '格式错误'}`);
    }
  };

  const handleImportBrowserCsv = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const text = await file.text();
      const importedServices = parseBrowserCsvToServices(text);
      if (importedServices.length === 0) {
        showToastMsg('CSV 中未找到可导入的账号密码');
        return;
      }
      const now = Date.now();
      const nextRecords = [...records];
      for (const svc of importedServices) {
        const env = await encryptEnvelopeSession(svc, svc.id);
        nextRecords.push({
          itemId: svc.id,
          envelope: env,
          revision: 0,
          deleted: false,
          updatedAt: now,
        });
      }
      saveEncryptedRecords(nextRecords);
      setRecords(nextRecords);
      const nextSummaries = await buildServiceSummariesSession(nextRecords);
      setServices(nextSummaries);
      showToastMsg(`🚀 已智能归类并三层加密导入 ${importedServices.length} 个服务`);
      if (meta) runSilentAutoSync(meta, nextRecords);
    } catch (err) {
      showToastMsg(`CSV 导入失败：${err instanceof Error ? err.message : '解析错误'}`);
    }
  };

  const auditStats = useMemo(() => {
    let totalWithPw = 0;
    let weakCount = 0;
    for (const s of services) {
      for (const a of s.accounts) {
        if (a.hasPassword) {
          totalWithPw++;
          if (a.passwordStrength <= 1) weakCount++;
        }
      }
    }
    return { totalWithPw, weakCount };
  }, [services]);

  // ==================== 未解锁界面 ====================
  if (!unlocked) {
    const usingDpapiUnlock = Boolean(meta && hasDpapiKey && !manualSkOverride);
    return (
      <div className="auth-shell">
        <div className="auth-card">
          <div className="brand-mark">
            <ShieldCheck size={30} />
          </div>
          <h1 className="auth-title">
            {meta ? '解锁 AegisVault' : setupMode === 'restore' ? '从 Cloudflare 云端恢复' : '创建零知识密码库'}
          </h1>
          <p className="auth-sub">
            {meta
              ? '全链路 Rust 物理内存隔离：密钥永不进入 JS 内存，按需单条解密。'
              : setupMode === 'restore'
              ? '输入原有邮箱、主密码与紧急恢复卡 Secret Key，从 Cloudflare 拉取并本地解密。'
              : '首次初始化将生成 256-bit Secret Key，与主密码通过 Argon2id 在 Rust 内派生密钥。'}
          </p>

          {!meta && (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6, background: 'var(--bg-surface-secondary)', padding: 4, borderRadius: 12, marginBottom: 16 }}>
              <button
                type="button"
                className="btn-secondary"
                style={{
                  border: 'none',
                  background: setupMode === 'create' ? 'var(--bg-surface)' : 'transparent',
                  boxShadow: setupMode === 'create' ? 'var(--shadow-sm)' : 'none',
                }}
                onClick={() => {
                  setSetupMode('create');
                  if (!secretKey) setSecretKey(generateSecretKey());
                  setAuthError('');
                }}
              >
                创建新密码库
              </button>
              <button
                type="button"
                className="btn-secondary"
                style={{
                  border: 'none',
                  background: setupMode === 'restore' ? 'var(--bg-surface)' : 'transparent',
                  boxShadow: setupMode === 'restore' ? 'var(--shadow-sm)' : 'none',
                }}
                onClick={() => {
                  setSetupMode('restore');
                  setSecretKey('');
                  setAuthError('');
                }}
              >
                从 CF 云端恢复
              </button>
            </div>
          )}

          <form onSubmit={handleSetupOrUnlock} autoComplete="off">
            {!meta && (
              <FormField label="账号标识（用于 Cloudflare 云同步）">
                {(id) => (
                  <input
                    id={id}
                    className="apple-input"
                    type="email"
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="name@example.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    required
                  />
                )}
              </FormField>
            )}

            {!meta && setupMode === 'restore' && (
              <FormField label="Cloudflare 同步服务器地址">
                {(id) => (
                  <input
                    id={id}
                    className="apple-input mono"
                    type="url"
                    autoComplete="off"
                    spellCheck={false}
                    value={serverUrl}
                    onChange={(e) => setServerUrl(e.target.value)}
                    required
                  />
                )}
              </FormField>
            )}

            {usingDpapiUnlock ? (
              <div className="jit-banner" style={{ marginBottom: 14 }}>
                <span>🛡️ 根密钥已由 Windows DPAPI 硬件加密托管，仅需输入主密码</span>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ padding: '2px 8px', fontSize: 11 }}
                  onClick={() => setManualSkOverride(true)}
                >
                  手动输入
                </button>
              </div>
            ) : !meta && setupMode === 'create' ? (
              <div className="field-group">
                <div className="field-label">
                  <span>256-bit Secret Key（本地根密钥）</span>
                  <button
                    type="button"
                    className="btn-secondary"
                    style={{ padding: '2px 8px', fontSize: 11 }}
                    onClick={() => downloadEmergencyKit()}
                  >
                    <Download size={12} /> 导出恢复卡
                  </button>
                </div>
                <div className="secret-key-box mono">
                  <span>{secretKey}</span>
                  <button
                    type="button"
                    className="btn-secondary"
                    style={{ padding: '4px 8px' }}
                    onClick={() => {
                      copySecretProtected(secretKey, 20);
                      showToastMsg('📋 已复制 Secret Key（20秒后清空剪贴板）');
                    }}
                  >
                    <Copy size={13} />
                  </button>
                </div>
              </div>
            ) : (
              <FormField label="256-bit Secret Key（本地根密钥）">
                {(id) => (
                  <>
                    <input
                      id={id}
                      className="apple-input mono"
                      type="password"
                      autoComplete="off"
                      spellCheck={false}
                      placeholder="A3-XXXXXX-XXXXXX-..."
                      value={secretKey}
                      onChange={(e) => setSecretKey(e.target.value)}
                      required
                    />
                    {!meta && setupMode === 'restore' && (
                      <details style={{ marginTop: 6, fontSize: 12, color: 'var(--text-secondary)' }}>
                        <summary style={{ cursor: 'pointer', fontWeight: 600 }}>用 2 份 Shamir 恢复碎片还原 Secret Key</summary>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 6 }}>
                          <FormField label="恢复碎片 A" hideLabel bare>
                            {(shardAId) => (
                              <input
                                id={shardAId}
                                className="apple-input mono"
                                style={{ fontSize: 11, padding: '7px 10px' }}
                                placeholder="碎片 A (AEGIS-SHARD-1OF3-...)"
                                value={restoreShardA}
                                onChange={(e) => setRestoreShardA(e.target.value)}
                              />
                            )}
                          </FormField>
                          <FormField label="恢复碎片 B" hideLabel bare>
                            {(shardBId) => (
                              <input
                                id={shardBId}
                                className="apple-input mono"
                                style={{ fontSize: 11, padding: '7px 10px' }}
                                placeholder="碎片 B (AEGIS-SHARD-2OF3-...)"
                                value={restoreShardB}
                                onChange={(e) => setRestoreShardB(e.target.value)}
                              />
                            )}
                          </FormField>
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={() => {
                              try {
                                const sk = combineShamirShares([restoreShardA, restoreShardB]);
                                setSecretKey(sk);
                                setRestoreShardA('');
                                setRestoreShardB('');
                                showToastMsg('✅ 已从 2 份碎片还原出 Secret Key 并自动填入');
                              } catch (err) {
                                showToastMsg(err instanceof Error ? err.message : '碎片无效');
                              }
                            }}
                          >
                            还原并填入 Secret Key
                          </button>
                        </div>
                      </details>
                    )}
                  </>
                )}
              </FormField>
            )}

            <FormField
              label="主密码（Master Password）"
              actions={
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ padding: '2px 8px', fontSize: 11 }}
                  onClick={() => setShowKeypad((v) => !v)}
                >
                  <Keyboard size={12} /> {showKeypad ? '收起安全键盘' : '防Hook安全键盘'}
                </button>
              }
            >
              {(id) => (
                <>
                  <input
                    id={id}
                    className="apple-input"
                    type="password"
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="至少 8 位强密码"
                    value={masterPassword}
                    onChange={(e) => setMasterPassword(e.target.value)}
                    required
                  />
                  {showKeypad && (
                    <SecureKeypad
                      onChar={(ch) => setMasterPassword((p) => p + ch)}
                      onBackspace={() => setMasterPassword((p) => p.slice(0, -1))}
                    />
                  )}
                </>
              )}
            </FormField>

            {isTauriRuntime() && !usingDpapiUnlock && (
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, color: 'var(--text-secondary)', marginBottom: 14 }}>
                <input type="checkbox" checked={saveDpapi} onChange={(e) => setSaveDpapi(e.target.checked)} />
                使用 Windows DPAPI 硬件加密托管本机根密钥（以后只需输主密码）
              </label>
            )}

            {authError && (
              <div style={{ color: 'var(--danger)', fontSize: 13, marginBottom: 12, fontWeight: 600 }}>
                {authError}
              </div>
            )}

            <button className="btn-primary" type="submit" disabled={authBusy}>
              {authBusy ? <RefreshCw size={16} /> : <Unlock size={16} />}
              {authBusy ? '正在 Rust 内执行 Argon2id 密钥派生...' : meta ? '本地解锁保险库' : setupMode === 'restore' ? '连接 Cloudflare 恢复数据' : '初始化并进入'}
            </button>
          </form>

          <div
            style={{
              marginTop: 18,
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              fontSize: 12,
              color: 'var(--text-tertiary)',
            }}
          >
            <span>
              运行环境：{isTauriRuntime() ? 'Tauri Windows 加固原生版' : 'Web 本地预览模式'}
            </span>
            <button
              type="button"
              className="btn-secondary"
              style={{ padding: '4px 9px', fontSize: 12 }}
              onClick={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
            >
              {theme === 'light' ? <Moon size={13} /> : <Sun size={13} />}
              {theme === 'light' ? '深色' : '浅色'}
            </button>
          </div>
        </div>
        {toast && <div className="floating-toast">{toast}</div>}
      </div>
    );
  }

  // ==================== 已解锁主界面 ====================
  const isAccountRevealed = Boolean(
    jitRevealed && selectedAccount && jitRevealed.accountId === selectedAccount.id
  );
  const revealedRemainingSec = isAccountRevealed && jitRevealed
    ? Math.max(0, Math.ceil((jitRevealed.expiresAt - nowTick) / 1000))
    : 0;
  const totp =
    isAccountRevealed && jitRevealed?.totpSecret
      ? generateTotp(jitRevealed.totpSecret, nowTick)
      : null;

  const showVaultList = activeTab !== 'shield' && activeTab !== 'generator';

  return (
    <>
      <input ref={csvInputRef} type="file" accept=".csv,text/csv" style={{ display: 'none' }} onChange={handleImportBrowserCsv} />
      <input ref={backupInputRef} type="file" accept=".aegis,.json" style={{ display: 'none' }} onChange={handleImportColdBackup} />

      {privacyBlurred && (
        <div
          className="privacy-curtain"
          role="dialog"
          aria-modal="true"
          aria-labelledby="privacy-curtain-title"
          aria-describedby="privacy-curtain-desc"
          onClick={() => setPrivacyBlurred(false)}
          onKeyDown={(e) => {
            if (e.key === 'Escape' || e.key === 'Enter') {
              e.preventDefault();
              setPrivacyBlurred(false);
            } else if (e.key === 'Tab') {
              e.preventDefault();
              privacyRestoreBtnRef.current?.focus();
            }
          }}
        >
          <Shield size={44} color="var(--accent)" aria-hidden="true" />
          <h2 id="privacy-curtain-title" style={{ fontSize: 18, fontWeight: 700 }}>
            防窥屏隐私保护已激活
          </h2>
          <p id="privacy-curtain-desc" style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
            窗口失焦已自动清除明文显示并模糊界面，点击按钮或按 Esc / Enter 恢复
          </p>
          <button
            ref={privacyRestoreBtnRef}
            type="button"
            className="btn-primary privacy-curtain-btn"
            onClick={(e) => {
              e.stopPropagation();
              setPrivacyBlurred(false);
            }}
          >
            恢复显示
          </button>
        </div>
      )}

      <div className="app-layout" inert={privacyBlurred}>
        <aside className="sidebar">
          <div className="sidebar-header">
            <div className="sidebar-brand">
              <ShieldCheck size={20} color="var(--accent)" />
              <span>AegisVault</span>
            </div>
            <button
              className="btn-secondary"
              style={{ padding: '5px 7px' }}
              onClick={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
              title="切换浅色/深色外观"
            >
              {theme === 'light' ? <Moon size={14} /> : <Sun size={14} />}
            </button>
          </div>

          <div>
            <div className="nav-section-title">服务与账户 ({totalAccountCount})</div>
            <button className={`nav-item ${activeTab === 'all' ? 'active' : ''}`} onClick={() => setActiveTab('all')}>
              <span className="nav-item-left"><KeyRound size={16} /> 全部服务</span>
              <span className="nav-count">{activeServices.length}</span>
            </button>
            <button className={`nav-item ${activeTab === 'favorites' ? 'active' : ''}`} onClick={() => setActiveTab('favorites')}>
              <span className="nav-item-left"><Star size={16} /> 常用收藏</span>
              <span className="nav-count">{activeServices.filter((s) => s.favorite).length}</span>
            </button>
            <button className={`nav-item ${activeTab === 'login' ? 'active' : ''}`} onClick={() => setActiveTab('login')}>
              <span className="nav-item-left"><Unlock size={16} /> 网站与应用</span>
              <span className="nav-count">{activeServices.filter((s) => s.category === 'login').length}</span>
            </button>
            <button className={`nav-item ${activeTab === 'card' ? 'active' : ''}`} onClick={() => setActiveTab('card')}>
              <span className="nav-item-left"><CreditCard size={16} /> 银行卡</span>
              <span className="nav-count">{activeServices.filter((s) => s.category === 'card').length}</span>
            </button>
            <button className={`nav-item ${activeTab === 'note' ? 'active' : ''}`} onClick={() => setActiveTab('note')}>
              <span className="nav-item-left"><FileText size={16} /> 安全笔记</span>
              <span className="nav-count">{activeServices.filter((s) => s.category === 'note').length}</span>
            </button>
            <button className={`nav-item ${activeTab === 'trash' ? 'active' : ''}`} onClick={() => setActiveTab('trash')}>
              <span className="nav-item-left"><Trash2 size={16} /> 最近删除</span>
              <span className="nav-count">{trashedServices.length}</span>
            </button>
          </div>

          <div>
            <div className="nav-section-title">安全中心</div>
            <button className={`nav-item ${activeTab === 'shield' ? 'active' : ''}`} onClick={() => setActiveTab('shield')}>
              <span className="nav-item-left"><Shield size={16} /> 盾牌 / 备份 / 改密</span>
            </button>
            <button className={`nav-item ${activeTab === 'generator' ? 'active' : ''}`} onClick={() => setActiveTab('generator')}>
              <span className="nav-item-left"><Sparkles size={16} /> 强密码生成器</span>
            </button>
          </div>

          <div className="sidebar-footer">
            <button className="btn-secondary" onClick={handleSync} disabled={syncing}>
              <Cloud size={14} /> {syncing ? '同步中...' : 'Cloudflare 云同步'}
            </button>
            <button className="btn-danger" style={{ justifyContent: 'center' }} onClick={lockVault}>
              <Lock size={14} /> 立即锁定 (Ctrl+L)
            </button>
          </div>
        </aside>

        {showVaultList && (
          <section className="list-pane">
            <div className="list-toolbar">
              <div className="search-box">
                <Search size={14} color="var(--text-tertiary)" />
                <FormField label="搜索服务名、账号、标签" hideLabel bare>
                  {(id) => (
                    <input
                      id={id}
                      ref={searchInputRef}
                      placeholder="搜服务名、账号、标签..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                    />
                  )}
                </FormField>
                <span className="kbd-hint">Ctrl K</span>
              </div>
              <button
                className="btn-primary"
                style={{ width: 'auto', padding: '8px 11px', borderRadius: 10 }}
                onClick={() => {
                  setForm(createEmptyForm());
                  setEditing(true);
                  setJitRevealed(null);
                }}
                title="新建服务与账户"
              >
                <Plus size={16} />
              </button>
            </div>

            <div className="item-list">
              {filteredServices.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '48px 16px', color: 'var(--text-tertiary)', fontSize: 13 }}>
                  暂无服务记录，点击右上角「+」新建，或在安全中心导入浏览器 CSV
                </div>
              ) : (
                filteredServices.map((svc) => {
                  const brand = getBrandVisual(svc.title, svc.url);
                  return (
                    <button
                      key={svc.id}
                      className={`vault-row ${selectedServiceId === svc.id ? 'active' : ''}`}
                      onClick={() => {
                        setSelectedServiceId(svc.id);
                        setSelectedAccountId(svc.accounts[0]?.id ?? null);
                        setEditing(false);
                        setJitRevealed(null);
                      }}
                    >
                      <div className="item-avatar" style={{ background: brand.bg }}>{brand.glyph}</div>
                      <div className="vault-row-meta">
                        <div className="vault-row-title">{svc.title}</div>
                        <div className="vault-row-sub">
                          {svc.accounts.map((a) => a.username || a.label).join(' · ')}
                        </div>
                      </div>
                      {svc.accounts.length > 1 && <span className="count-badge">{svc.accounts.length} 账户</span>}
                      {svc.favorite && <Star size={14} fill="#ff9500" color="#ff9500" />}
                    </button>
                  );
                })
              )}
            </div>
          </section>
        )}

        <main className="detail-pane" style={!showVaultList ? { gridColumn: '2 / 4' } : undefined}>
          {activeTab === 'shield' ? (
            <div style={{ maxWidth: 880 }}>
              <h2 style={{ fontSize: 24, fontWeight: 700, marginBottom: 6 }}>安全防护盾牌 · 云同步 · 数据管理</h2>
              <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 18 }}>
                全链路 Rust 物理内存密钥隔离 + 零后台托盘驻留（关窗即彻底销毁进程与内存）。
              </p>

              {/* 云同步与清理 */}
              <div className="inset-card">
                <div className="inset-row">
                  <div>
                    <FormField label="Cloudflare 零知识同步地址" labelClassName="inset-row-label" bare>
                      {(id) => (
                        <input
                          id={id}
                          className="apple-input mono"
                          style={{ marginTop: 4, width: 380, maxWidth: '100%' }}
                          value={serverUrl}
                          onChange={(e) => setServerUrl(e.target.value)}
                        />
                      )}
                    </FormField>
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button className="btn-secondary" onClick={handleSync} disabled={syncing}>
                      <Cloud size={14} /> 立即同步
                    </button>
                    <button className="btn-danger" onClick={handlePurgeCloud} disabled={syncing}>
                      <Trash2 size={14} /> 清空云端墓碑
                    </button>
                  </div>
                </div>
                <div className="inset-row">
                  <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, fontWeight: 600 }}>
                    <input
                      type="checkbox"
                      checked={autoSync}
                      onChange={(e) => {
                        const v = e.target.checked;
                        setAutoSync(v);
                        if (meta) {
                          const next = { ...meta, autoSync: v };
                          saveVaultMeta(next);
                          setMeta(next);
                        }
                      }}
                    />
                    自动静默云同步（保存/删除/导入后自动同步密文到 Cloudflare）
                  </label>
                  <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                    健康度：{services.length} 服务 / {auditStats.totalWithPw} 密码 · 弱密码 {auditStats.weakCount}
                  </span>
                </div>
              </div>

              {/* 隐私拖库密码体检 (k-Anonymity) */}
              <div className="inset-card">
                <div className="inset-row" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 10 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                    <div>
                      <div style={{ fontWeight: 700, fontSize: 14 }}>隐私拖库密码体检（k-Anonymity 协议）</div>
                      <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 2 }}>
                        仅发送密码 SHA-1 哈希前 5 位并启用随机填充（Add-Padding），绝不泄露真实密码，本地离线比对历史泄露库
                      </div>
                    </div>
                    <button className="btn-primary" style={{ width: 'auto', padding: '8px 14px', fontSize: 13 }} onClick={handleRunBreachAudit} disabled={breachBusy}>
                      <ShieldAlert size={14} /> {breachBusy ? '正在隐私比对...' : '立即体检'}
                    </button>
                  </div>
                  {breachHits !== null && (
                    breachHits.length === 0 ? (
                      <div className="status-pill ok">✅ 全部密码安全，未命中任何已知公开拖库记录</div>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        {breachHits.map((hit) => (
                          <div className="breach-hit-row" key={`${hit.serviceId}-${hit.accountId}`}>
                            <div>
                              <div style={{ fontWeight: 700, fontSize: 13, color: 'var(--danger)' }}>
                                {hit.serviceTitle} · {hit.accountLabel} ({hit.username})
                              </div>
                              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                                该密码在公开历史泄露库中出现过 {hit.pwnCount.toLocaleString()} 次，请尽快更换！
                              </div>
                            </div>
                            <button
                              className="btn-secondary"
                              onClick={() => {
                                setActiveTab('all');
                                setSelectedServiceId(hit.serviceId);
                                setSelectedAccountId(hit.accountId);
                              }}
                            >
                              前往修改
                            </button>
                          </div>
                        ))}
                      </div>
                    )
                  )}
                </div>
              </div>

              {/* Shamir 2-of-3 紧急恢复碎片卡（带二维码） */}
              <ShamirPanel hasDpapiKey={hasDpapiKey} onToast={showToastMsg} />

              {/* 数据导入导出 & DPAPI 根密钥管理 */}
              <div className="inset-card">
                <div className="inset-row">
                  <div>
                    <div className="inset-row-label">浏览器密码批量导入（Chrome / Edge / Bitwarden CSV）</div>
                    <div className="inset-row-value" style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                      纯本地解析并自动按网站域名合并为「服务 → 多账户」，立即三层加密
                    </div>
                  </div>
                  <button className="btn-secondary" onClick={() => csvInputRef.current?.click()}>
                    <Upload size={14} /> 导入 CSV
                  </button>
                </div>
                <div className="inset-row">
                  <div>
                    <div className="inset-row-label">离线冷备份（.aegis 全密文包）</div>
                    <div className="inset-row-value" style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                      不含任何明文，可安全存放在离线 U 盘长期归档
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button className="btn-secondary" onClick={handleExportColdBackup}>
                      <Download size={14} /> 导出冷备份
                    </button>
                    <button className="btn-secondary" onClick={() => backupInputRef.current?.click()}>
                      <Upload size={14} /> 导入冷备份
                    </button>
                  </div>
                </div>
                {isTauriRuntime() && (
                  <div className="inset-row">
                    <div>
                      <div className="inset-row-label">Windows DPAPI 硬件托管根密钥状态</div>
                      <div className="inset-row-value" style={{ fontSize: 13 }}>
                        {hasDpapiKey ? '✅ 已加密托管于本机当前 Windows 账号（平时仅需主密码解锁）' : '未托管（每次解锁需手动输入根密钥）'}
                      </div>
                    </div>
                    {hasDpapiKey && (
                      <div style={{ display: 'flex', gap: 8 }}>
                        <button className="btn-secondary" onClick={handleExportDpapiKit}>
                          <Download size={14} /> 重导恢复卡
                        </button>
                        <button className="btn-danger" onClick={handleClearDpapi}>
                          <Trash2 size={14} /> 清除托管
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* 修改主密码（全库重加密） */}
              <form className="inset-card" onSubmit={handleRekeySubmit} autoComplete="off">
                <div className="inset-row" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 10 }}>
                  <div style={{ fontWeight: 700, fontSize: 14 }}>修改主密码（Rust 全库重加密 + 原子更新 Cloudflare）</div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <FormField label="新主密码（至少 8 位）" hideLabel bare>
                      {(id) => (
                        <input
                          id={id}
                          className="apple-input"
                          style={{ flex: 1, minWidth: 200 }}
                          type="password"
                          autoComplete="off"
                          placeholder="输入新主密码（至少 8 位）"
                          value={rekeyNewPw}
                          onChange={(e) => setRekeyNewPw(e.target.value)}
                        />
                      )}
                    </FormField>
                    {!hasDpapiKey && (
                      <FormField label="256-bit Secret Key" hideLabel bare>
                        {(id) => (
                          <input
                            id={id}
                            className="apple-input mono"
                            style={{ flex: 1, minWidth: 200 }}
                            type="password"
                            autoComplete="off"
                            placeholder="输入您的 256-bit Secret Key"
                            value={rekeyManualSk}
                            onChange={(e) => setRekeyManualSk(e.target.value)}
                          />
                        )}
                      </FormField>
                    )}
                    <button className="btn-primary" style={{ width: 'auto', padding: '10px 16px' }} type="submit" disabled={rekeyBusy}>
                      <KeyRound size={14} /> {rekeyBusy ? '重加密中...' : '全库重加密'}
                    </button>
                  </div>
                </div>
              </form>

              {/* 安全盾牌卡片 */}
              <div className="shield-grid">
                {[
                  {
                    title: '100% Rust 密钥隔离 + 直写剪贴板',
                    ok: isTauriRuntime(),
                    desc: 'Windows 原生版下主密钥永不进入 WebView2/JS 内存，复制密码由 Rust 解密后直写受保护剪贴板。',
                  },
                  {
                    title: '按需单条解密 (JIT Decryption)',
                    ok: true,
                    desc: '解锁后绝不缓存全库明文密码；点击查看瞬间单条解密，15 秒自动擦除。',
                  },
                  {
                    title: 'Win32 进程 DACL 防内存读取',
                    ok: shield?.antiMemoryReadDacl,
                    desc: '拒绝同级普通进程调用 OpenProcess(PROCESS_VM_READ) 扫描本进程内存。',
                  },
                  {
                    title: 'CryptProtectMemory + VirtualLock',
                    ok: shield?.cryptProtectMemory,
                    desc: 'Rust 主密钥在物理内存中保持 DPAPI 加密且禁止换出到硬盘 pagefile.sys。',
                  },
                  {
                    title: '防截屏 / 防录屏 (WDA_EXCLUDEFROMCAPTURE)',
                    ok: shield?.antiScreenCapture,
                    desc: 'Windows DWM 底层屏蔽截图、OBS 与远程窥屏；失焦瞬间自动毛玻璃遮挡。',
                  },
                  {
                    title: '反 DLL 注入与全局钩子拦截',
                    ok: shield?.antiDllInjection && shield?.antiExtensionHooks,
                    desc: '拦截远程/低完整性 DLL 与全局 SetWindowsHookEx 钩子注入。',
                  },
                  {
                    title: '进程已加载 DLL 实时巡检',
                    ok: (shield?.suspiciousDlls?.length ?? 0) === 0,
                    desc:
                      (shield?.suspiciousDlls?.length ?? 0) === 0
                        ? '已扫描本进程全部模块，均来自受信任系统或应用目录。'
                        : `警告：检测到 ${shield?.suspiciousDlls.length} 个非受信任路径 DLL`,
                  },
                  {
                    title: '防抓包与防重放 (HTTPS + 无代理 + 签名)',
                    ok: shield?.proxyBypassEnabled,
                    desc: '强制无代理直连屏蔽 Fiddler/Charles，每次 CF 请求附带单次 Nonce 与 HMAC 签名。',
                  },
                ].map((card) => (
                  <div className="shield-card" key={card.title}>
                    <span className={`status-pill ${card.ok ? 'ok' : 'warn'}`}>
                      {card.ok ? <ShieldCheck size={12} /> : <ShieldAlert size={12} />}
                      {card.ok ? '已生效' : 'Windows 原生端生效'}
                    </span>
                    <div style={{ fontWeight: 700, fontSize: 14 }}>{card.title}</div>
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5 }}>{card.desc}</div>
                  </div>
                ))}
              </div>
            </div>
          ) : activeTab === 'generator' ? (
            <div style={{ maxWidth: 560 }}>
              <h2 style={{ fontSize: 24, fontWeight: 700, marginBottom: 16 }}>强密码生成器</h2>
              <div className="inset-card">
                <div className="inset-row">
                  <div className="mono" style={{ fontSize: 18, fontWeight: 700, wordBreak: 'break-all' }}>
                    {genPreview}
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button
                      className="btn-secondary"
                      onClick={() =>
                        setGenPreview(
                          generatePassword({
                            length: genLen,
                            uppercase: genUpper,
                            lowercase: genLower,
                            numbers: genNum,
                            symbols: genSym,
                          })
                        )
                      }
                    >
                      <RefreshCw size={14} />
                    </button>
                    <button
                      className="btn-primary"
                      style={{ width: 'auto', padding: '8px 14px' }}
                      onClick={() => {
                        copySecretProtected(genPreview, 20);
                        showToastMsg('📋 已复制生成的强密码（20秒后清空剪贴板）');
                      }}
                    >
                      <Copy size={14} /> 复制
                    </button>
                  </div>
                </div>
                <div className="inset-row">
                  <span>密码强度：{evaluatePasswordStrength(genPreview).label}</span>
                  <span style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
                    约 {evaluatePasswordStrength(genPreview).entropyBits} bits 熵值
                  </span>
                </div>
                <div className="inset-row">
                  <FormField label={`长度：${genLen}`} bare>
                    {(id) => (
                      <input
                        id={id}
                        type="range"
                        min={10}
                        max={48}
                        value={genLen}
                        onChange={(e) => {
                          const next = Number(e.target.value);
                          setGenLen(next);
                          setGenPreview(
                            generatePassword({
                              length: next,
                              uppercase: genUpper,
                              lowercase: genLower,
                              numbers: genNum,
                              symbols: genSym,
                            })
                          );
                        }}
                      />
                    )}
                  </FormField>
                </div>
                <div className="inset-row">
                  <label><input type="checkbox" checked={genUpper} onChange={(e) => setGenUpper(e.target.checked)} /> 大写</label>
                  <label><input type="checkbox" checked={genLower} onChange={(e) => setGenLower(e.target.checked)} /> 小写</label>
                  <label><input type="checkbox" checked={genNum} onChange={(e) => setGenNum(e.target.checked)} /> 数字</label>
                  <label><input type="checkbox" checked={genSym} onChange={(e) => setGenSym(e.target.checked)} /> 符号</label>
                </div>
              </div>
            </div>
          ) : editing ? (
            <form onSubmit={handleSaveForm} autoComplete="off" style={{ maxWidth: 640 }}>
              <div className="detail-header">
                <h2 style={{ fontSize: 22, fontWeight: 700 }}>
                  {form.id ? `编辑 / 追加「${form.title}」子账户` : '新建服务与账户'}
                </h2>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" className="btn-secondary" onClick={() => setEditing(false)}>取消</button>
                  <button type="submit" className="btn-primary" style={{ width: 'auto', padding: '8px 16px' }}>
                    <Check size={15} /> 三层加密保存
                  </button>
                </div>
              </div>

              <div className="inset-card" style={{ padding: 18 }}>
                <FormField label="服务分类">
                  {(id) => (
                    <select
                      id={id}
                      className="apple-input"
                      value={form.category}
                      onChange={(e) => setForm({ ...form, category: e.target.value as ItemCategory })}
                    >
                      <option value="login">网站与应用</option>
                      <option value="card">银行卡</option>
                      <option value="note">安全笔记</option>
                    </select>
                  )}
                </FormField>
                <FormField label="网站 / 软件名称 *">
                  {(id) => (
                    <input
                      id={id}
                      className="apple-input"
                      autoComplete="off"
                      placeholder="例如：GitHub / Google / Steam / 招商银行"
                      value={form.title}
                      onChange={(e) => setForm({ ...form, title: e.target.value })}
                      required
                    />
                  )}
                </FormField>
                <FormField label="网站地址 (URL)">
                  {(id) => (
                    <input
                      id={id}
                      className="apple-input"
                      autoComplete="off"
                      placeholder="https://"
                      value={form.url}
                      onChange={(e) => setForm({ ...form, url: e.target.value })}
                    />
                  )}
                </FormField>

                <hr style={{ border: 'none', borderTop: '1px solid var(--border-subtle)', margin: '14px 0' }} />

                <FormField label="子账户标签 *">
                  {(id) => (
                    <input
                      id={id}
                      className="apple-input"
                      autoComplete="off"
                      placeholder="例如：主力号 / 工作号 / 美区小号"
                      value={form.label}
                      onChange={(e) => setForm({ ...form, label: e.target.value })}
                      required
                    />
                  )}
                </FormField>
                <FormField label="用户名 / 邮箱 / 卡号">
                  {(id) => (
                    <input
                      id={id}
                      className="apple-input"
                      autoComplete="off"
                      spellCheck={false}
                      value={form.username}
                      onChange={(e) => setForm({ ...form, username: e.target.value })}
                    />
                  )}
                </FormField>
                <FormField
                  label="密码 / 安全码"
                  actions={
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        type="button"
                        className="btn-secondary"
                        style={{ padding: '2px 8px', fontSize: 11 }}
                        onClick={() => setShowEditKeypad((v) => !v)}
                      >
                        <Keyboard size={11} /> {showEditKeypad ? '收起安全键盘' : '防Hook安全键盘'}
                      </button>
                      <button
                        type="button"
                        className="btn-secondary"
                        style={{ padding: '2px 8px', fontSize: 11 }}
                        onClick={() =>
                          setForm({
                            ...form,
                            password: generatePassword({
                              length: 20,
                              uppercase: true,
                              lowercase: true,
                              numbers: true,
                              symbols: true,
                            }),
                          })
                        }
                      >
                        <Sparkles size={11} /> 随机强密码
                      </button>
                    </div>
                  }
                >
                  {(id) => (
                    <>
                      <input
                        id={id}
                        className="apple-input mono"
                        autoComplete="off"
                        spellCheck={false}
                        value={form.password}
                        onChange={(e) => setForm({ ...form, password: e.target.value })}
                      />
                      {showEditKeypad && (
                        <SecureKeypad
                          onChar={(ch) => setForm((f) => ({ ...f, password: f.password + ch }))}
                          onBackspace={() => setForm((f) => ({ ...f, password: f.password.slice(0, -1) }))}
                        />
                      )}
                    </>
                  )}
                </FormField>
                <FormField label="2FA TOTP 密钥（Base32，可选）">
                  {(id) => (
                    <input
                      id={id}
                      className="apple-input mono"
                      autoComplete="off"
                      spellCheck={false}
                      placeholder="JBSWY3DPEHPK3PXP"
                      value={form.totpSecret}
                      onChange={(e) => setForm({ ...form, totpSecret: e.target.value })}
                    />
                  )}
                </FormField>

                {/* 自定义加密字段 */}
                <div className="field-group">
                  <div className="field-label">
                    <span>自定义加密字段（如 CVV、有效期、密保问题）</span>
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ padding: '2px 8px', fontSize: 11 }}
                      onClick={() =>
                        setForm((f) => ({
                          ...f,
                          customFields: [...f.customFields, { key: '', value: '' }],
                        }))
                      }
                    >
                      <Plus size={11} /> 添加字段
                    </button>
                  </div>
                  {form.customFields.map((cf, idx) => (
                    <div key={idx} style={{ display: 'flex', gap: 6, marginBottom: 6 }}>
                      <FormField label={`自定义字段 ${idx + 1} 名称`} hideLabel bare>
                        {(id) => (
                          <input
                            id={id}
                            className="apple-input"
                            style={{ width: '38%' }}
                            placeholder="字段名"
                            value={cf.key}
                            onChange={(e) => {
                              const next = [...form.customFields];
                              next[idx] = { ...next[idx], key: e.target.value };
                              setForm({ ...form, customFields: next });
                            }}
                          />
                        )}
                      </FormField>
                      <FormField label={`自定义字段 ${idx + 1} 值`} hideLabel bare>
                        {(id) => (
                          <input
                            id={id}
                            className="apple-input mono"
                            style={{ flex: 1 }}
                            placeholder="字段值（加密保存）"
                            value={cf.value}
                            onChange={(e) => {
                              const next = [...form.customFields];
                              next[idx] = { ...next[idx], value: e.target.value };
                              setForm({ ...form, customFields: next });
                            }}
                          />
                        )}
                      </FormField>
                      <button
                        type="button"
                        className="btn-danger"
                        onClick={() =>
                          setForm({
                            ...form,
                            customFields: form.customFields.filter((_, i) => i !== idx),
                          })
                        }
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  ))}
                </div>

                <FormField label="该账户备注">
                  {(id) => (
                    <textarea
                      id={id}
                      className="apple-textarea"
                      value={form.notes}
                      onChange={(e) => setForm({ ...form, notes: e.target.value })}
                    />
                  )}
                </FormField>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
                  <input
                    type="checkbox"
                    checked={form.favorite}
                    onChange={(e) => setForm({ ...form, favorite: e.target.checked })}
                  />
                  将此服务设为常用收藏
                </label>
              </div>
            </form>
          ) : selectedService && selectedAccount ? (
            <div style={{ maxWidth: 680 }}>
              <div className="detail-header">
                <div className="detail-hero">
                  <div
                    className="detail-avatar"
                    style={{ background: getBrandVisual(selectedService.title, selectedService.url).bg }}
                  >
                    {getBrandVisual(selectedService.title, selectedService.url).glyph}
                  </div>
                  <div>
                    <h2 style={{ fontSize: 22, fontWeight: 700 }}>{selectedService.title}</h2>
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                      共 {selectedService.accounts.length} 个关联账户 · {selectedService.url || '本地加密服务'}
                      {selectedService.trashedAt ? ' · 已移入最近删除' : ' · Ctrl+Shift+C 静默复制密码'}
                    </div>
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  {selectedService.trashedAt ? (
                    <>
                      <button className="btn-secondary" onClick={() => handleRestoreFromTrash(selectedService.id)}>
                        <RotateCcw size={14} /> 还原服务
                      </button>
                      <button className="btn-danger" onClick={() => handlePermanentShred(selectedService.id)}>
                        <Trash2 size={14} /> 彻底粉碎销毁
                      </button>
                    </>
                  ) : (
                    <button
                      className="btn-secondary"
                      onClick={() => {
                        setForm(createEmptyForm(selectedService));
                        setEditing(true);
                        setJitRevealed(null);
                      }}
                    >
                      <UserPlus size={14} /> 追加同服务账号
                    </button>
                  )}
                </div>
              </div>

              <div className="account-pill-bar">
                <Users size={14} color="var(--text-tertiary)" />
                {selectedService.accounts.map((acc) => (
                  <button
                    key={acc.id}
                    className={`account-pill ${selectedAccount.id === acc.id ? 'active' : ''}`}
                    onClick={() => {
                      setSelectedAccountId(acc.id);
                      setJitRevealed(null);
                    }}
                  >
                    <span>{acc.label}</span>
                  </button>
                ))}
              </div>

              <div className="jit-banner">
                <span>
                  {isAccountRevealed
                    ? `🔓 按需解密生效中：${revealedRemainingSec} 秒后自动擦除明文显示`
                    : '🛡️ 零驻留保护：当前密码保持密文，点「安全复制」直接由 Rust 写入剪贴板'}
                </span>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button
                    className="btn-secondary"
                    style={{ padding: '4px 9px', fontSize: 12 }}
                    onClick={async () => {
                      const fullSvc = await decryptServiceJITSession(records, selectedService.id);
                      const fullAcc = fullSvc?.accounts.find((a) => a.id === selectedAccount.id);
                      if (!fullAcc) return;
                      setForm({
                        id: selectedService.id,
                        category: selectedService.category,
                        title: selectedService.title,
                        url: selectedService.url,
                        favorite: selectedService.favorite,
                        accountId: fullAcc.id,
                        label: fullAcc.label,
                        username: fullAcc.username,
                        password: fullAcc.password,
                        originalPassword: fullAcc.password,
                        totpSecret: fullAcc.totpSecret,
                        notes: fullAcc.notes,
                        customFields: fullAcc.customFields ?? [],
                        passwordHistory: fullAcc.passwordHistory ?? [],
                      });
                      setEditing(true);
                      setJitRevealed(null);
                    }}
                  >
                    <Edit3 size={12} /> 编辑此号
                  </button>
                  <button
                    className="btn-danger"
                    style={{ padding: '4px 9px', fontSize: 12 }}
                    onClick={() => handleDeleteAccount(selectedService.id, selectedAccount.id)}
                  >
                    <Trash2 size={12} /> 删除此号
                  </button>
                </div>
              </div>

              <div className="inset-card">
                <div className="inset-row">
                  <div>
                    <div className="inset-row-label">账户标签</div>
                    <div className="inset-row-value">{selectedAccount.label}</div>
                  </div>
                </div>

                {selectedAccount.username && (
                  <div className="inset-row">
                    <div>
                      <div className="inset-row-label">用户名 / 账号</div>
                      <div className="inset-row-value">{selectedAccount.username}</div>
                    </div>
                    <button className="btn-secondary" onClick={() => handleJitCopyField('username')}>
                      <Copy size={14} /> 复制
                    </button>
                  </div>
                )}

                {selectedAccount.hasPassword && (
                  <div className="inset-row">
                    <div>
                      <div className="inset-row-label">
                        密码 · 强度：{STRENGTH_LABELS[selectedAccount.passwordStrength]}
                      </div>
                      <div className="inset-row-value mono">
                        {isAccountRevealed && jitRevealed ? jitRevealed.password : '••••••••••••••••'}
                      </div>
                    </div>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button className="btn-secondary" onClick={handleJitReveal}>
                        {isAccountRevealed ? <EyeOff size={14} /> : <Eye size={14} />}
                        {isAccountRevealed ? '隐藏' : '按需查看'}
                      </button>
                      <button className="btn-secondary" onClick={() => handleJitCopyField('password')}>
                        <Copy size={14} /> 安全复制
                      </button>
                    </div>
                  </div>
                )}

                {selectedAccount.hasTotp && (
                  <div className="inset-row">
                    <div>
                      <div className="inset-row-label">
                        两步验证码 (TOTP){totp ? ` · ${totp.remainingSeconds}s 后刷新` : ' · 已加密'}
                      </div>
                      <div className="inset-row-value mono" style={{ fontSize: 22, color: 'var(--accent)', letterSpacing: 3 }}>
                        {totp ? `${totp.code.slice(0, 3)} ${totp.code.slice(3)}` : '••• •••'}
                      </div>
                    </div>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button className="btn-secondary" onClick={handleJitReveal}>
                        {isAccountRevealed ? <EyeOff size={14} /> : <Eye size={14} />}
                      </button>
                      <button className="btn-secondary" onClick={() => handleJitCopyField('totp')}>
                        <Copy size={14} /> 复制
                      </button>
                    </div>
                  </div>
                )}

                {isAccountRevealed && jitRevealed?.customFields.map((cf, i) => (
                  <div className="inset-row" key={i}>
                    <div>
                      <div className="inset-row-label">{cf.key || '自定义字段'}</div>
                      <div className="inset-row-value mono">{cf.value}</div>
                    </div>
                    <button
                      className="btn-secondary"
                      onClick={() => {
                        copySecretProtected(cf.value, 20);
                        showToastMsg(`📋 已复制「${cf.key}」（20秒后清空）`);
                      }}
                    >
                      <Copy size={14} /> 复制
                    </button>
                  </div>
                ))}

                {isAccountRevealed && jitRevealed?.notes && (
                  <div className="inset-row">
                    <div>
                      <div className="inset-row-label">加密备注</div>
                      <div className="inset-row-value" style={{ whiteSpace: 'pre-wrap' }}>{jitRevealed.notes}</div>
                    </div>
                  </div>
                )}

                {selectedAccount.historyCount > 0 && (
                  <div className="inset-row" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 8 }}>
                    <div className="inset-row-label" style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                      <History size={13} /> 历史密码记录（{selectedAccount.historyCount} 条）
                    </div>
                    {isAccountRevealed && jitRevealed ? (
                      jitRevealed.passwordHistory.map((h, i) => (
                        <div key={i} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, padding: '4px 8px', background: 'var(--bg-surface-secondary)', borderRadius: 8 }}>
                          <span className="mono">{h.password}</span>
                          <span style={{ color: 'var(--text-tertiary)' }}>{new Date(h.changedAt).toLocaleDateString()}</span>
                        </div>
                      ))
                    ) : (
                      <div style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>点击上方「按需查看」临时解密历史密码</div>
                    )}
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div style={{ height: '100%', display: 'grid', placeItems: 'center', color: 'var(--text-tertiary)' }}>
              <div style={{ textAlign: 'center' }}>
                <ShieldCheck size={46} style={{ marginBottom: 10, opacity: 0.45 }} />
                <div style={{ fontSize: 15, fontWeight: 600 }}>选择一个服务查看，或点击「+」新建</div>
                <div style={{ fontSize: 12, marginTop: 6 }}>支持在同一个网站/软件下挂载多个子账户，或导入 Chrome/Edge CSV</div>
              </div>
            </div>
          )}
        </main>
      </div>

      <nav className="mobile-tabbar" inert={privacyBlurred}>
        <button className={`mobile-tab ${activeTab === 'all' ? 'active' : ''}`} onClick={() => setActiveTab('all')}>
          <KeyRound size={18} /> 服务
        </button>
        <button className={`mobile-tab ${activeTab === 'generator' ? 'active' : ''}`} onClick={() => setActiveTab('generator')}>
          <Sparkles size={18} /> 生成器
        </button>
        <button className={`mobile-tab ${activeTab === 'shield' ? 'active' : ''}`} onClick={() => setActiveTab('shield')}>
          <Shield size={18} /> 安全盾
        </button>
        <button className="mobile-tab" onClick={lockVault}>
          <Lock size={18} /> 锁定
        </button>
      </nav>

      {toast && <div className="floating-toast">{toast}</div>}
    </>
  );
};
