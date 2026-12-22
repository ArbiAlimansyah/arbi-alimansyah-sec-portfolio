import type { ReactNode } from 'react';

export type NodeStatusTone = 'neutral' | 'pass' | 'warn' | 'crit' | 'info';

interface NodeCardProps {
  /** 1-based stage number, rendered as 01, 02, ... */
  index: number;
  title: string;
  subtitle: string;
  statusLabel: string;
  statusTone?: NodeStatusTone;
  meta?: ReactNode;
  isSelected: boolean;
  onClick: () => void;
  drawerId?: string;
}

const TONE_CLASS: Record<NodeStatusTone, string> = {
  neutral: '',
  pass: 'badge-pass',
  warn: 'badge-warn',
  crit: 'badge-crit',
  info: 'badge-info',
};

/**
 * Tier-4 interactive node: a real <button> with keyboard support, focus ring,
 * selected ring and a single semantic status pill. The click hint lives in the
 * footer as Cobalt text (no second bordered pill), so Cobalt always means action.
 */
export function NodeCard({
  index,
  title,
  subtitle,
  statusLabel,
  statusTone = 'neutral',
  meta,
  isSelected,
  onClick,
  drawerId = 'architecture-rationale-drawer',
}: NodeCardProps) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-expanded={isSelected}
      aria-controls={drawerId}
      className={`node-card group ${isSelected ? 'node-card-selected' : ''}`}
    >
      <span className="flex items-center justify-between gap-2">
        <span className="font-mono text-xs font-medium text-ink-subtle">
          {String(index).padStart(2, '0')}
        </span>
        <span className={`badge-static ${TONE_CLASS[statusTone]}`}>{statusLabel}</span>
      </span>

      <span className="mt-2 block text-sm font-semibold leading-snug text-ink">{title}</span>
      <span className="mt-0.5 block text-xs leading-relaxed text-ink-muted">{subtitle}</span>

      {meta && <span className="mt-2 block font-mono text-xs text-ink-subtle">{meta}</span>}

      <span className="mt-3 border-t border-hairline pt-2 text-xs font-semibold text-action">
        <span className="inline-block transition-transform group-hover:translate-x-0.5">
          Inspect ↗
        </span>
      </span>
    </button>
  );
}
