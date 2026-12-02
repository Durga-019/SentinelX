import React, { useId } from 'react';

interface RiskScoreGaugeProps {
  score: number;
  size?: 'sm' | 'md' | 'lg';
  label?: string;
}

export const RiskScoreGauge: React.FC<RiskScoreGaugeProps> = ({
  score,
  size = 'md',
  label = 'Risk Score',
}) => {
  const gradientId = useId();
  const clamped = Math.max(0, Math.min(100, Math.round(score || 0)));

  const radius = size === 'lg' ? 68 : size === 'sm' ? 42 : 54;
  const strokeWidth = size === 'lg' ? 12 : size === 'sm' ? 8 : 10;
  const circumference = Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  const getRiskMeta = (val: number) => {
    if (val >= 80)
      return { text: 'Critical', colorClass: 'text-red-400', stroke: '#ef4444' };
    if (val >= 60)
      return { text: 'High', colorClass: 'text-orange-400', stroke: '#f97316' };
    if (val >= 35)
      return { text: 'Moderate', colorClass: 'text-amber-400', stroke: '#f59e0b' };
    return { text: 'Low', colorClass: 'text-emerald-400', stroke: '#10b981' };
  };

  const meta = getRiskMeta(clamped);
  const svgWidth = (radius + strokeWidth) * 2;
  const svgHeight = radius + strokeWidth + 12;
  const centerX = svgWidth / 2;
  const centerY = radius + strokeWidth / 2 + 4;

  const arcPath = `M ${centerX - radius} ${centerY} A ${radius} ${radius} 0 0 1 ${
    centerX + radius
  } ${centerY}`;

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative" style={{ width: svgWidth, height: svgHeight }}>
        <svg width={svgWidth} height={svgHeight} className="overflow-visible">
          <defs>
            <linearGradient id={gradientId} x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#10b981" />
              <stop offset="45%" stopColor="#f59e0b" />
              <stop offset="75%" stopColor="#f97316" />
              <stop offset="100%" stopColor="#ef4444" />
            </linearGradient>
          </defs>

          {/* Background Track */}
          <path
            d={arcPath}
            fill="none"
            stroke="#1e293b"
            strokeWidth={strokeWidth}
            strokeLinecap="round"
          />

          {/* Progress Arc */}
          <path
            d={arcPath}
            fill="none"
            stroke={`url(#${gradientId})`}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            className="transition-all duration-700 ease-out"
          />
        </svg>

        <div className="absolute inset-x-0 bottom-0 flex flex-col items-center">
          <span
            className={`font-mono font-bold leading-none ${
              size === 'lg'
                ? 'text-3xl'
                : size === 'sm'
                ? 'text-xl'
                : 'text-2xl'
            } text-white`}
          >
            {clamped}
          </span>
          <span className="text-[11px] font-mono text-gray-500 mt-0.5">/ 100</span>
        </div>
      </div>

      <div className="mt-2 flex items-center gap-2">
        <span className="text-xs text-gray-400">{label}:</span>
        <span className={`text-xs font-semibold uppercase tracking-wider ${meta.colorClass}`}>
          {meta.text}
        </span>
      </div>
    </div>
  );
};

export default RiskScoreGauge;
