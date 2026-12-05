import React, { useMemo, useState } from 'react';
import { Delete, Shuffle } from 'lucide-react';

interface SecureKeypadProps {
  onChar: (ch: string) => void;
  onBackspace: () => void;
}

const LOWER = '1234567890qwertyuiopasdfghjklzxcvbnm!@#$'.split('');
const UPPER = '1234567890QWERTYUIOPASDFGHJKLZXCVBNM%^&*'.split('');

function shuffleArray(arr: string[]): string[] {
  const copy = [...arr];
  const rand = new Uint32Array(copy.length);
  crypto.getRandomValues(rand);
  for (let i = copy.length - 1; i > 0; i--) {
    const j = rand[i] % (i + 1);
    const tmp = copy[i];
    copy[i] = copy[j];
    copy[j] = tmp;
  }
  return copy;
}

/**
 * Anti-Keylogger Virtual Keypad:
 * Inputs characters via mouse/touch events inside the WDA_EXCLUDEFROMCAPTURE window,
 * completely bypassing global Win32 SetWindowsHookEx(WH_KEYBOARD_LL) keyloggers.
 */
export const SecureKeypad: React.FC<SecureKeypadProps> = ({ onChar, onBackspace }) => {
  const [shifted, setShifted] = useState(false);
  const [shuffleSeed, setShuffleSeed] = useState(1);

  const keys = useMemo(() => {
    const base = shifted ? UPPER : LOWER;
    return shuffleSeed > 0 ? shuffleArray(base) : base;
  }, [shifted, shuffleSeed]);

  return (
    <div className="vkb-container">
      <div className="vkb-header">
        <span>🛡️ 防键盘监控安全键盘（随机乱序）</span>
        <div style={{ display: 'flex', gap: 6 }}>
          <button
            type="button"
            className="btn-secondary"
            style={{ padding: '3px 8px', fontSize: 11 }}
            onClick={() => setShifted((s) => !s)}
          >
            {shifted ? '大写' : '小写'}
          </button>
          <button
            type="button"
            className="btn-secondary"
            style={{ padding: '3px 8px', fontSize: 11 }}
            onClick={() => setShuffleSeed((n) => n + 1)}
            title="重新打乱键位"
          >
            <Shuffle size={12} /> 乱序
          </button>
          <button
            type="button"
            className="btn-secondary"
            style={{ padding: '3px 8px', fontSize: 11 }}
            onClick={onBackspace}
          >
            <Delete size={12} />
          </button>
        </div>
      </div>
      <div className="vkb-grid">
        {keys.map((k, idx) => (
          <button
            key={`${k}-${idx}`}
            type="button"
            className="vkb-key mono"
            onClick={() => onChar(k)}
          >
            {k}
          </button>
        ))}
      </div>
    </div>
  );
};
