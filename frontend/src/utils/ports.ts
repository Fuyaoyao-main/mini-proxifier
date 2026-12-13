export interface ParsedPortsResult {
  ports?: number[];
  error?: string;
}

/**
 * Strictly parses a rule's port specification.
 * - Truly blank input means "all ports" (returns { ports: undefined }).
 * - Non-empty input must contain only valid integer ports in 1..65535 separated by
 *   commas, semicolons, or whitespace.
 * - Ranges (e.g. "443-445"), out-of-range ports (e.g. "65536", "0"), or mixed invalid
 *   entries (e.g. "80,abc") reject the entire save and identify the offending token.
 */
export function parseRulePortsStrict(raw: string): ParsedPortsResult {
  const trimmed = raw.trim();
  if (trimmed === '') {
    return { ports: undefined };
  }

  const tokens = trimmed.split(/[,，;；\s]+/).filter(Boolean);
  if (tokens.length === 0) {
    return { error: '端口输入不包含有效数字；留空表示匹配全部端口' };
  }

  const ports: number[] = [];
  const seen = new Set<number>();
  for (const tok of tokens) {
    if (!/^\d+$/.test(tok)) {
      return {
        error: `无效端口项「${tok}」：仅支持 1-65535 的单个整数端口（不支持端口区间或非数字），请修正后再保存`,
      };
    }
    const n = Number(tok);
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      return {
        error: `端口「${tok}」超出有效范围（需在 1 到 65535 之间），请修正后再保存`,
      };
    }
    if (!seen.has(n)) {
      seen.add(n);
      ports.push(n);
    }
  }

  return { ports };
}
