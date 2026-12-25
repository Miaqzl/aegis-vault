import React, { useState } from 'react';
import QRCode from 'qrcode';
import { Copy, Download, QrCode, ShieldCheck, Wand2 } from 'lucide-react';
import { combineShamirShares, splitSecretShamir, type ShamirShare } from '@aegis/crypto-core';
import { copySecretProtected, dpapiExportSecretKey, isTauriRuntime } from '../lib/nativeBridge';
import { FormField } from './FormField';

interface ShamirPanelProps {
  hasDpapiKey: boolean;
  onToast: (msg: string) => void;
}

interface RenderedShare extends ShamirShare {
  qrSvg: string;
}

export const ShamirPanel: React.FC<ShamirPanelProps> = ({ hasDpapiKey, onToast }) => {
  const [manualSk, setManualSk] = useState('');
  const [shares, setShares] = useState<RenderedShare[]>([]);
  const [combine1, setCombine1] = useState('');
  const [combine2, setCombine2] = useState('');
  const [recoveredSk, setRecoveredSk] = useState('');

  const handleGenerate = async () => {
    try {
      let sk = manualSk.trim();
      if (!sk && isTauriRuntime() && hasDpapiKey) {
        sk = await dpapiExportSecretKey();
      }
      if (!sk) {
        onToast('请先输入您的 256-bit Secret Key');
        return;
      }
      const rawShares = splitSecretShamir(sk, 2, 3);
      const rendered: RenderedShare[] = [];
      for (const sh of rawShares) {
        const qrSvg = await QRCode.toString(sh.encoded, {
          type: 'svg',
          margin: 1,
          width: 148,
          color: { dark: '#1d1d1f', light: '#ffffff' },
        });
        rendered.push({ ...sh, qrSvg });
      }
      setShares(rendered);
      setManualSk('');
      onToast('🧩 已生成 3 份 Shamir 2-of-3 恢复碎片（任意 2 份可还原，单份泄露零风险）');
    } catch (err) {
      onToast(err instanceof Error ? err.message : '生成碎片失败');
    }
  };

  const handleDownloadPrintableHtml = () => {
    if (shares.length !== 3) return;
    const html = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><title>AegisVault 2-of-3 紧急恢复碎片卡</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif; background: #f5f5f7; padding: 24px; color: #1d1d1f; }
  h1 { text-align: center; font-size: 22px; margin-bottom: 6px; }
  p.sub { text-align: center; font-size: 13px; color: #6e6e73; margin-bottom: 24px; }
  .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 18px; max-width: 960px; margin: 0 auto; }
  .card { background: #fff; border: 1.5px dashed #c7c7cc; border-radius: 18px; padding: 20px; text-align: center; page-break-inside: avoid; }
  .tag { display: inline-block; background: #e8f2ff; color: #007aff; font-weight: 700; font-size: 12px; padding: 4px 10px; border-radius: 999px; margin-bottom: 10px; }
  .qr { margin: 10px auto; width: 156px; height: 156px; }
  .code { font-family: ui-monospace, Consolas, monospace; font-size: 10px; word-break: break-all; background: #f5f5f7; padding: 8px; border-radius: 8px; margin-top: 10px; }
  @media print { body { background: #fff; } }
</style></head><body>
<h1>AegisVault · Shamir 2-of-3 紧急恢复碎片卡</h1>
<p class="sub">请裁剪后分别存放在 3 个不同安全地点（如：家里抽屉 / 离线 U 盘 / 信任家人）。单独泄露任意 1 份信息量为 0，凑齐任意 2 份即可还原根密钥。</p>
<div class="grid">
${shares
  .map(
    (s) => `<div class="card">
  <div class="tag">恢复碎片 ${s.index} / 3（需任意 2 份）</div>
  <div class="qr">${s.qrSvg}</div>
  <div class="code">${s.encoded}</div>
</div>`
  )
  .join('\n')}
</div></body></html>`;
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'AegisVault-Shamir-2of3-Cards.html';
    a.click();
    URL.revokeObjectURL(url);
    onToast('🖨️ 已导出可打印的 3 份独立二维码恢复卡');
  };

  const handleCombineTest = () => {
    try {
      const sk = combineShamirShares([combine1, combine2]);
      setRecoveredSk(sk);
      onToast('✅ 2 份碎片成功还原出完整 256-bit Secret Key！');
    } catch (err) {
      setRecoveredSk('');
      onToast(err instanceof Error ? err.message : '还原失败');
    }
  };

  return (
    <div className="inset-card">
      <div className="inset-row" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 12 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
          <div>
            <div style={{ fontWeight: 700, fontSize: 14, display: 'flex', alignItems: 'center', gap: 6 }}>
              <QrCode size={15} color="var(--accent)" /> Shamir 2-of-3 紧急碎片恢复卡（带二维码）
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 3 }}>
              GF(256) 密码学秘密共享：单份碎片信息量为 0，任意 2 份可 100% 还原根密钥，并支持未来 Android 扫码恢复
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            {!hasDpapiKey && (
              <FormField label="256-bit Secret Key（用于生成碎片）" hideLabel bare>
                {(id) => (
                  <input
                    id={id}
                    className="apple-input mono"
                    style={{ width: 220, padding: '7px 10px', fontSize: 12 }}
                    type="password"
                    autoComplete="off"
                    placeholder="输入 Secret Key 生成碎片"
                    value={manualSk}
                    onChange={(e) => setManualSk(e.target.value)}
                  />
                )}
              </FormField>
            )}
            <button type="button" className="btn-secondary" onClick={handleGenerate}>
              <Wand2 size={14} /> 生成 3 份碎片二维码
            </button>
            {shares.length === 3 && (
              <button type="button" className="btn-primary" style={{ width: 'auto', padding: '8px 13px', fontSize: 13 }} onClick={handleDownloadPrintableHtml}>
                <Download size={14} /> 导出可打印卡片
              </button>
            )}
          </div>
        </div>

        {shares.length === 3 && (
          <div className="shamir-grid">
            {shares.map((s) => (
              <div className="shamir-card" key={s.index}>
                <span className="status-pill ok">
                  <ShieldCheck size={11} /> 碎片 {s.index} / 3
                </span>
                <div
                  className="shamir-qr"
                  dangerouslySetInnerHTML={{ __html: s.qrSvg }}
                />
                <div className="mono" style={{ fontSize: 10, wordBreak: 'break-all', color: 'var(--text-secondary)' }}>
                  {s.encoded}
                </div>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ width: '100%', padding: '5px 8px', fontSize: 11 }}
                  onClick={() => {
                    copySecretProtected(s.encoded, 20);
                    onToast(`📋 已复制碎片 ${s.index}/3（20秒后清空剪贴板）`);
                  }}
                >
                  <Copy size={12} /> 复制碎片 {s.index}
                </button>
              </div>
            ))}
          </div>
        )}

        <details style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
          <summary style={{ cursor: 'pointer', fontWeight: 600 }}>验证 / 用任意 2 份碎片还原根密钥</summary>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 10 }}>
            <FormField label="恢复碎片 A" hideLabel bare>
              {(id) => (
                <input
                  id={id}
                  className="apple-input mono"
                  style={{ fontSize: 12 }}
                  placeholder="粘贴碎片 A (AEGIS-SHARD-1OF3-...)"
                  value={combine1}
                  onChange={(e) => setCombine1(e.target.value)}
                />
              )}
            </FormField>
            <FormField label="恢复碎片 B" hideLabel bare>
              {(id) => (
                <input
                  id={id}
                  className="apple-input mono"
                  style={{ fontSize: 12 }}
                  placeholder="粘贴碎片 B (AEGIS-SHARD-2OF3-...)"
                  value={combine2}
                  onChange={(e) => setCombine2(e.target.value)}
                />
              )}
            </FormField>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <button type="button" className="btn-secondary" onClick={handleCombineTest}>
                还原根密钥
              </button>
              {recoveredSk && (
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => {
                    copySecretProtected(recoveredSk, 20);
                    onToast('📋 已复制还原的 Secret Key（20秒后清空）');
                  }}
                >
                  <Copy size={12} /> 复制还原结果
                </button>
              )}
            </div>
          </div>
        </details>
      </div>
    </div>
  );
};
