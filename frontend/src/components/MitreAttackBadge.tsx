import React from 'react';
import { Crosshair } from 'lucide-react';

interface MitreAttackBadgeProps {
  tactic?: string;
  technique?: string;
  techniqueId?: string;
}

export const MitreAttackBadge: React.FC<MitreAttackBadgeProps> = ({
  tactic,
  technique,
  techniqueId,
}) => {
  if (!tactic && !technique && !techniqueId) {
    return null;
  }

  return (
    <div className="inline-flex flex-wrap items-center gap-1.5 px-2.5 py-1 rounded-lg bg-purple-500/10 border border-purple-500/30 text-xs">
      <Crosshair className="w-3.5 h-3.5 text-purple-400 flex-shrink-0" />
      <span className="font-mono font-semibold text-purple-300">
        MITRE ATT&amp;CK
      </span>
      {tactic && (
        <>
          <span className="text-gray-600">|</span>
          <span className="text-purple-200">{tactic}</span>
        </>
      )}
      {(technique || techniqueId) && (
        <>
          <span className="text-gray-600">&bull;</span>
          <span className="font-mono text-cyan-300">
            {techniqueId ? `${techniqueId} ` : ''}
            {technique}
          </span>
        </>
      )}
    </div>
  );
};

export default MitreAttackBadge;
