import React from 'react';
import {
  AlertCircle,
  Brain,
  CheckCircle2,
  ClipboardList,
  FileSearch,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type { AIExplanationData } from '../types';
import LoadingSpinner from './LoadingSpinner';
import MitreAttackBadge from './MitreAttackBadge';

interface AIExplanationProps {
  explanation: AIExplanationData | null | undefined;
  isGenerating?: boolean;
  onGenerate?: () => void;
}

export const AIExplanation: React.FC<AIExplanationProps> = ({
  explanation,
  isGenerating = false,
  onGenerate,
}) => {
  if (isGenerating) {
    return (
      <div className="cyber-card p-8 border-cyan-500/30">
        <LoadingSpinner label="SentinelX AI analyzing threat context & MITRE mappings..." />
      </div>
    );
  }

  if (!explanation) {
    return (
      <div className="cyber-card p-6 border-dashed border-gray-700/90 text-center">
        <div className="w-12 h-12 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center mx-auto mb-3">
          <Brain className="w-6 h-6 text-cyan-400" />
        </div>
        <h3 className="text-base font-semibold text-white">
          AI Threat Analysis Not Generated Yet
        </h3>
        <p className="text-sm text-gray-400 mt-1 max-w-md mx-auto">
          Run SentinelX AI triage to summarize what happened, inspect suspicious
          indicators, and generate actionable SOC remediation steps.
        </p>
        {onGenerate && (
          <button onClick={onGenerate} className="cyber-btn-primary mt-4">
            <Sparkles className="w-4 h-4" />
            Generate AI Explanation
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="cyber-card border-cyan-500/30 overflow-hidden shadow-glow-cyan">
      {/* Header */}
      <div className="px-6 py-4 bg-gradient-to-r from-cyan-500/10 via-emerald-500/10 to-transparent border-b border-gray-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center">
            <Brain className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <h3 className="text-base font-semibold text-white flex items-center gap-2">
              SentinelX AI Analysis
              {typeof explanation.confidence_score === 'number' && (
                <span className="px-2 py-0.5 rounded-full text-[11px] font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                  {Math.round(explanation.confidence_score)}% Confidence
                </span>
              )}
            </h3>
            {explanation.generated_at && (
              <p className="text-xs text-gray-400 font-mono">
                Generated {new Date(explanation.generated_at).toLocaleString()}
              </p>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2">
          <MitreAttackBadge
            tactic={explanation.mitre_tactic}
            technique={explanation.mitre_technique}
          />
          {onGenerate && (
            <button
              onClick={onGenerate}
              className="cyber-btn-secondary py-1.5 px-3 text-xs"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Regenerate
            </button>
          )}
        </div>
      </div>

      {/* Sections */}
      <div className="p-6 space-y-6">
        {/* What Happened */}
        <section>
          <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300 mb-2">
            <FileSearch className="w-4 h-4" />
            <h4>What Happened</h4>
          </div>
          <p className="text-sm text-gray-200 leading-relaxed bg-gray-950/60 p-4 rounded-lg border border-gray-800/80">
            {explanation.what_happened}
          </p>
        </section>

        {/* Why Suspicious */}
        <section>
          <div className="flex items-center gap-2 text-sm font-semibold text-amber-300 mb-2">
            <AlertCircle className="w-4 h-4" />
            <h4>Why Suspicious</h4>
          </div>
          <p className="text-sm text-gray-200 leading-relaxed bg-gray-950/60 p-4 rounded-lg border border-gray-800/80">
            {explanation.why_suspicious}
          </p>
        </section>

        {/* Evidence */}
        <section>
          <div className="flex items-center gap-2 text-sm font-semibold text-purple-300 mb-2">
            <ClipboardList className="w-4 h-4" />
            <h4>Evidence</h4>
          </div>
          {explanation.evidence && explanation.evidence.length > 0 ? (
            <ul className="space-y-2">
              {explanation.evidence.map((item, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-2.5 text-sm text-gray-300 bg-gray-950/60 px-3.5 py-2.5 rounded-lg border border-gray-800/80 font-mono"
                >
                  <span className="text-purple-400 font-bold select-none">&gt;</span>
                  <span className="break-all">{item}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-gray-500 italic">No discrete indicators listed.</p>
          )}
        </section>

        {/* Investigation Steps & Recommended Actions */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <section>
            <div className="flex items-center gap-2 text-sm font-semibold text-blue-300 mb-2">
              <CheckCircle2 className="w-4 h-4" />
              <h4>Investigation Steps</h4>
            </div>
            <ol className="space-y-2">
              {(explanation.investigation_steps || []).map((step, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-3 text-sm text-gray-300 bg-gray-950/60 p-3 rounded-lg border border-gray-800/80"
                >
                  <span className="flex-shrink-0 w-5 h-5 rounded-full bg-blue-500/20 text-blue-300 text-xs font-mono flex items-center justify-center mt-0.5">
                    {idx + 1}
                  </span>
                  <span>{step}</span>
                </li>
              ))}
            </ol>
          </section>

          <section>
            <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300 mb-2">
              <ShieldCheck className="w-4 h-4" />
              <h4>Recommended Actions</h4>
            </div>
            <ul className="space-y-2">
              {(explanation.recommended_actions || []).map((action, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-2.5 text-sm text-gray-200 bg-emerald-500/5 p-3 rounded-lg border border-emerald-500/20"
                >
                  <ShieldCheck className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
                  <span>{action}</span>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </div>
    </div>
  );
};

export default AIExplanation;
