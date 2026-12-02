import React, { useEffect, useState } from 'react';
import { ArrowDownRight, ArrowUpRight, Minus } from 'lucide-react';

type AccentVariant = 'emerald' | 'red' | 'amber' | 'blue' | 'cyan';

interface StatsCardProps {
  label: string;
  value: number | string;
  icon: React.ComponentType<{ className?: string }>;
  trend?: number;
  trendLabel?: string;
  accent?: AccentVariant;
  suffix?: string;
  invertTrendColor?: boolean;
}

const ACCENT_STYLES: Record<
  AccentVariant,
  { iconBg: string; iconText: string; borderHover: string; glow: string }
> = {
  emerald: {
    iconBg: 'bg-emerald-500/15 border-emerald-500/30',
    iconText: 'text-emerald-400',
    borderHover: 'hover:border-emerald-500/40',
    glow: 'hover:shadow-glow-emerald',
  },
  red: {
    iconBg: 'bg-red-500/15 border-red-500/30',
    iconText: 'text-red-400',
    borderHover: 'hover:border-red-500/40',
    glow: 'hover:shadow-glow-red',
  },
  amber: {
    iconBg: 'bg-amber-500/15 border-amber-500/30',
    iconText: 'text-amber-400',
    borderHover: 'hover:border-amber-500/40',
    glow: 'hover:shadow-glow-amber',
  },
  blue: {
    iconBg: 'bg-blue-500/15 border-blue-500/30',
    iconText: 'text-blue-400',
    borderHover: 'hover:border-blue-500/40',
    glow: 'hover:shadow-glow-blue',
  },
  cyan: {
    iconBg: 'bg-cyan-500/15 border-cyan-500/30',
    iconText: 'text-cyan-400',
    borderHover: 'hover:border-cyan-500/40',
    glow: 'hover:shadow-glow-cyan',
  },
};

export const StatsCard: React.FC<StatsCardProps> = ({
  label,
  value,
  icon: Icon,
  trend,
  trendLabel = 'vs last 7d',
  accent = 'emerald',
  suffix = '',
  invertTrendColor = false,
}) => {
  const [displayValue, setDisplayValue] = useState<number | string>(
    typeof value === 'number' ? 0 : value
  );

  useEffect(() => {
    if (typeof value !== 'number') {
      setDisplayValue(value);
      return;
    }

    const duration = 550;
    const startTime = performance.now();
    const startVal = 0;
    const endVal = value;

    let rafId: number;
    const animate = (now: number) => {
      const elapsed = now - startTime;
      const progress = Math.min(elapsed / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      const current = Math.round(startVal + (endVal - startVal) * eased);
      setDisplayValue(current);
      if (progress < 1) {
        rafId = requestAnimationFrame(animate);
      }
    };

    rafId = requestAnimationFrame(animate);
    return () => cancelAnimationFrame(rafId);
  }, [value]);

  const style = ACCENT_STYLES[accent];

  const renderTrend = () => {
    if (trend === undefined || trend === null) return null;

    const isPositive = trend > 0;
    const isNeutral = trend === 0;
    const goodDirection = invertTrendColor ? !isPositive : isPositive;

    const colorClass = isNeutral
      ? 'text-gray-400 bg-gray-800'
      : goodDirection
      ? 'text-emerald-400 bg-emerald-500/10'
      : 'text-red-400 bg-red-500/10';

    return (
      <div className="flex items-center gap-1.5 mt-3">
        <span
          className={`inline-flex items-center gap-0.5 px-2 py-0.5 rounded-full text-xs font-medium ${colorClass}`}
        >
          {isNeutral ? (
            <Minus className="w-3 h-3" />
          ) : isPositive ? (
            <ArrowUpRight className="w-3 h-3" />
          ) : (
            <ArrowDownRight className="w-3 h-3" />
          )}
          {Math.abs(trend)}%
        </span>
        <span className="text-xs text-gray-500">{trendLabel}</span>
      </div>
    );
  };

  return (
    <div
      className={`cyber-card p-5 transition-all duration-200 ${style.borderHover} ${style.glow}`}
    >
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-gray-400">
            {label}
          </p>
          <p className="mt-2 text-2xl sm:text-3xl font-bold text-white tracking-tight font-mono">
            {typeof displayValue === 'number'
              ? displayValue.toLocaleString()
              : displayValue}
            {suffix}
          </p>
        </div>
        <div
          className={`w-11 h-11 rounded-xl border flex items-center justify-center flex-shrink-0 ${style.iconBg}`}
        >
          <Icon className={`w-5 h-5 ${style.iconText}`} />
        </div>
      </div>
      {renderTrend()}
    </div>
  );
};

export default StatsCard;
