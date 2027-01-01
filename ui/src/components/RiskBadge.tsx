import { Lock } from 'lucide-react';
import { CLEAN_OUTCOME_LABELS, LEFTOVER_CONFIDENCE_LABELS } from '../i18n/labels';
import type {
  FileCleanOutcomeKind,
  LeftoverConfidence,
  PackageUpgradeStatus,
  RiskTier,
} from '../api/types';

function DotStatus({
  dotVar,
  label,
  title,
  textClass = 'text-[var(--text-secondary)]',
}: {
  dotVar: string;
  label: string;
  title?: string;
  textClass?: string;
}) {
  return (
    <span
      title={title}
      className={`inline-flex shrink-0 items-center gap-1.5 text-[11px] font-medium ${textClass}`}
    >
      <span
        className="h-1.5 w-1.5 shrink-0 rounded-full"
        style={{ backgroundColor: `var(${dotVar})` }}
      />
      <span>{label}</span>
    </span>
  );
}

interface RiskBadgeProps {
  tier: RiskTier;
  note?: string;
}

export function RiskBadge({ tier, note }: RiskBadgeProps) {
  if (tier === 'safe') {
    return (
      <DotStatus
        dotVar="--dot-safe"
        label="低风险"
        title={note}
        textClass="text-[var(--badge-safe-fg)]"
      />
    );
  }
  if (tier === 'moderate') {
    return (
      <DotStatus
        dotVar="--dot-info"
        label="可清理"
        title={note}
        textClass="text-[var(--badge-info-fg)]"
      />
    );
  }
  return (
    <DotStatus
      dotVar="--dot-warn"
      label="谨慎清理"
      title={note}
      textClass="text-[var(--badge-warn-fg)]"
    />
  );
}

export function ConfidenceBadge({ confidence }: { confidence: LeftoverConfidence }) {
  const dotVar =
    confidence === 'very_high'
      ? '--dot-safe'
      : confidence === 'high'
        ? '--dot-info'
        : confidence === 'questionable'
          ? '--dot-warn'
          : '--dot-danger';
  const textClass =
    confidence === 'very_high'
      ? 'text-[var(--badge-safe-fg)]'
      : confidence === 'high'
        ? 'text-[var(--badge-info-fg)]'
        : confidence === 'questionable'
          ? 'text-[var(--badge-warn-fg)]'
          : 'text-[var(--badge-danger-fg)]';
  return (
    <DotStatus
      dotVar={dotVar}
      label={LEFTOVER_CONFIDENCE_LABELS[confidence]}
      textClass={textClass}
    />
  );
}

interface ProtectedLockBadgeProps {
  label?: string;
  title?: string;
}

export function ProtectedLockBadge({
  label = '只读保护',
  title = '系统保护项，只读展示，禁止修改或删除。',
}: ProtectedLockBadgeProps) {
  return (
    <span
      title={title}
      className="inline-flex shrink-0 items-center gap-1 text-[11px] font-medium text-[var(--text-muted)]"
    >
      <Lock className="h-3 w-3 shrink-0" strokeWidth={1.65} />
      <span>{label}</span>
    </span>
  );
}

export function OutcomeBadge({ kind }: { kind: FileCleanOutcomeKind }) {
  switch (kind) {
    case 'deleted':
      return (
        <DotStatus
          dotVar="--dot-safe"
          label={CLEAN_OUTCOME_LABELS.deleted}
          textClass="text-[var(--badge-safe-fg)]"
        />
      );
    case 'not_immediately_completed':
      return (
        <DotStatus
          dotVar="--dot-warn"
          label={CLEAN_OUTCOME_LABELS.not_immediately_completed}
          textClass="text-[var(--badge-warn-fg)]"
        />
      );
    case 'skipped_protected':
      return (
        <DotStatus
          dotVar="--dot-neutral"
          label={CLEAN_OUTCOME_LABELS.skipped_protected}
          textClass="text-[var(--text-muted)]"
        />
      );
    case 'failed':
      return (
        <DotStatus
          dotVar="--dot-danger"
          label={CLEAN_OUTCOME_LABELS.failed}
          textClass="text-[var(--badge-danger-fg)]"
        />
      );
  }
}

export function UpgradeStatusBadge({ status }: { status: PackageUpgradeStatus }) {
  switch (status) {
    case 'succeeded':
      return <DotStatus dotVar="--dot-safe" label="成功" textClass="text-[var(--badge-safe-fg)]" />;
    case 'failed':
      return <DotStatus dotVar="--dot-danger" label="失败" textClass="text-[var(--badge-danger-fg)]" />;
    case 'skipped':
      return <DotStatus dotVar="--dot-neutral" label="已跳过" textClass="text-[var(--text-muted)]" />;
    case 'cancelled':
      return <DotStatus dotVar="--dot-warn" label="已取消" textClass="text-[var(--badge-warn-fg)]" />;
  }
}
