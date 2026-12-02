import React from 'react';
import type { ActionStatus, AlertStatus, IncidentStatus, Severity } from '../types';

interface AlertBadgeProps {
  severity: Severity | string;
  size?: 'sm' | 'md';
  pulse?: boolean;
}

const SEVERITY_MAP: Record<
  string,
  { bg: string; text: string; border: string; dot: string; label: string }
> = {
  critical: {
    bg: 'bg-red-500/15',
    text: 'text-red-400',
    border: 'border-red-500/40',
    dot: 'bg-red-500',
    label: 'Critical',
  },
  high: {
    bg: 'bg-orange-500/15',
    text: 'text-orange-400',
    border: 'border-orange-500/40',
    dot: 'bg-orange-500',
    label: 'High',
  },
  medium: {
    bg: 'bg-yellow-500/15',
    text: 'text-yellow-400',
    border: 'border-yellow-500/40',
    dot: 'bg-yellow-500',
    label: 'Medium',
  },
  low: {
    bg: 'bg-blue-500/15',
    text: 'text-blue-400',
    border: 'border-blue-500/40',
    dot: 'bg-blue-500',
    label: 'Low',
  },
  info: {
    bg: 'bg-gray-500/15',
    text: 'text-gray-300',
    border: 'border-gray-500/40',
    dot: 'bg-gray-400',
    label: 'Info',
  },
};

export const AlertBadge: React.FC<AlertBadgeProps> = ({
  severity,
  size = 'sm',
  pulse = false,
}) => {
  const key = severity?.toLowerCase() || 'info';
  const style = SEVERITY_MAP[key] || SEVERITY_MAP.info;
  const sizeClass =
    size === 'md' ? 'px-3 py-1 text-xs' : 'px-2.5 py-0.5 text-[11px]';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full font-semibold uppercase tracking-wider border ${style.bg} ${style.text} ${style.border} ${sizeClass}`}
    >
      <span
        className={`w-1.5 h-1.5 rounded-full ${style.dot} ${
          pulse && key === 'critical' ? 'animate-pulse' : ''
        }`}
      />
      {style.label}
    </span>
  );
};

interface StatusBadgeProps {
  status: AlertStatus | IncidentStatus | ActionStatus | string;
}

const STATUS_MAP: Record<string, string> = {
  new: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  open: 'bg-red-500/15 text-red-300 border-red-500/30',
  investigating: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  escalated: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
  contained: 'bg-blue-500/15 text-blue-300 border-blue-500/30',
  resolved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  closed: 'bg-gray-600/20 text-gray-300 border-gray-600/40',
  false_positive: 'bg-gray-600/20 text-gray-400 border-gray-600/40',
  pending: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  approved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  executed: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  rejected: 'bg-red-500/15 text-red-300 border-red-500/30',
};

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status }) => {
  const key = status?.toLowerCase() || 'open';
  const style =
    STATUS_MAP[key] || 'bg-gray-700/40 text-gray-300 border-gray-600/40';
  const formatted = key.replace(/_/g, ' ');

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-md text-[11px] font-medium capitalize border ${style}`}
    >
      {formatted}
    </span>
  );
};

export default AlertBadge;
