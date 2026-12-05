export interface BrandVisual {
  bg: string;
  glyph: string;
}

const BRAND_RULES: Array<{ match: RegExp; bg: string; glyph?: string }> = [
  { match: /github/i, bg: 'linear-gradient(145deg, #24292e, #0d1117)', glyph: 'GH' },
  { match: /google|gmail|youtube/i, bg: 'linear-gradient(145deg, #4285f4, #1a73e8)', glyph: 'G' },
  { match: /apple|icloud/i, bg: 'linear-gradient(145deg, #3a3a3c, #1c1c1e)', glyph: '' },
  { match: /cloudflare/i, bg: 'linear-gradient(145deg, #f6821f, #e55b00)', glyph: 'CF' },
  { match: /steam/i, bg: 'linear-gradient(145deg, #1b2838, #2a475e)', glyph: 'ST' },
  { match: /discord/i, bg: 'linear-gradient(145deg, #5865f2, #4752c4)', glyph: 'DC' },
  { match: /bilibili|b站/i, bg: 'linear-gradient(145deg, #fb7299, #e84c7c)', glyph: 'B' },
  { match: /wechat|微信/i, bg: 'linear-gradient(145deg, #07c160, #059e4e)', glyph: '微' },
  { match: /alipay|支付宝/i, bg: 'linear-gradient(145deg, #1677ff, #0958d9)', glyph: '支' },
  { match: /twitter|\bx\.com\b/i, bg: 'linear-gradient(145deg, #14171a, #000000)', glyph: 'X' },
  { match: /openai|chatgpt/i, bg: 'linear-gradient(145deg, #10a37f, #0d8265)', glyph: 'AI' },
  { match: /microsoft|outlook|live\.com|xbox/i, bg: 'linear-gradient(145deg, #0078d4, #005a9e)', glyph: 'MS' },
  { match: /amazon|aws/i, bg: 'linear-gradient(145deg, #ff9900, #e67e00)', glyph: 'AZ' },
  { match: /netflix/i, bg: 'linear-gradient(145deg, #e50914, #b20710)', glyph: 'N' },
  { match: /notion/i, bg: 'linear-gradient(145deg, #2f3437, #191919)', glyph: 'No' },
  { match: /spotify/i, bg: 'linear-gradient(145deg, #1db954, #159442)', glyph: 'SP' },
  { match: /telegram/i, bg: 'linear-gradient(145deg, #2aabee, #1d93d2)', glyph: 'TG' },
  { match: /招商|招行|cmb/i, bg: 'linear-gradient(145deg, #d9261c, #a81710)', glyph: '招' },
  { match: /建设|建行|ccb/i, bg: 'linear-gradient(145deg, #0066b3, #004785)', glyph: '建' },
  { match: /工商|工行|icbc/i, bg: 'linear-gradient(145deg, #c7000b, #960008)', glyph: '工' },
  { match: /邮政|邮储|psbc/i, bg: 'linear-gradient(145deg, #007d3e, #005c2d)', glyph: '邮' },
  { match: /中国银行|中行|boc/i, bg: 'linear-gradient(145deg, #b81c22, #8c1217)', glyph: '中' },
  { match: /qq|腾讯|tencent/i, bg: 'linear-gradient(145deg, #12b7f5, #0088d6)', glyph: 'Q' },
  { match: /淘宝|taobao|阿里|aliyun/i, bg: 'linear-gradient(145deg, #ff6a00, #e55200)', glyph: '淘' },
  { match: /京东|jd\.com/i, bg: 'linear-gradient(145deg, #e1251b, #b81910)', glyph: '京' },
];

const FALLBACK_GRADIENTS = [
  'linear-gradient(145deg, #007aff, #0055d4)',
  'linear-gradient(145deg, #5856d6, #3634a3)',
  'linear-gradient(145deg, #34c759, #248a3d)',
  'linear-gradient(145deg, #ff9500, #c96a00)',
  'linear-gradient(145deg, #af52de, #8944ab)',
  'linear-gradient(145deg, #ff2d55, #d70040)',
  'linear-gradient(145deg, #32ade6, #0071a4)',
];

export function getBrandVisual(title: string, url?: string): BrandVisual {
  const haystack = `${title} ${url ?? ''}`;
  for (const rule of BRAND_RULES) {
    if (rule.match.test(haystack)) {
      return {
        bg: rule.bg,
        glyph: rule.glyph ?? (title.trim()[0] || '?').toUpperCase(),
      };
    }
  }
  let hash = 0;
  for (let i = 0; i < title.length; i++) {
    hash = (hash * 31 + title.charCodeAt(i)) >>> 0;
  }
  return {
    bg: FALLBACK_GRADIENTS[hash % FALLBACK_GRADIENTS.length],
    glyph: (title.trim()[0] || '?').toUpperCase(),
  };
}
