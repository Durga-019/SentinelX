import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { format } from 'date-fns';
import toast from 'react-hot-toast';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Flame,
  ShieldOff,
  Sparkles,
} from 'lucide-react';
import AIExplanation from '../components/AIExplanation';
import AlertBadge, { StatusBadge } from '../components/AlertBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import MitreAttackBadge from '../components/MitreAttackBadge';
import RiskScoreGauge from '../components/RiskScoreGauge';
import { getAlert, getAlertExplanation, updateAlert } from '../services/alerts';
import { getErrorMessage } from '../services/api';
import { createIncident } from '../services/incidents';
import type { Alert, AlertStatus } from '../types';

const STATUS_OPTIONS: { value: AlertStatus; label: string }[] = [
  { value: 'new', label: 'New' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'escalated', label: 'Escalated' },
  { value: 'resolved', label: 'Resolved' },
  { value: 'false_positive', label: 'False Positive' },
];

export const AlertDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [alert, setAlert] = useState<Alert | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isUpdating, setIsUpdating] = useState(false);
  const [isGeneratingAI, setIsGeneratingAI] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAlert = useCallback(async () => {
    if (!id) return;
    setIsLoading(true);
    setError(null);
    try {
      const data = await getAlert(id);
      setAlert(data);
    } catch (err) {
      setError(getErrorMessage(err, 'Failed to fetch alert details.'));
    } finally {
      setIsLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadAlert();
  }, [loadAlert]);

  const handleStatusChange = async (nextStatus: AlertStatus) => {
    if (!alert) return;
    setIsUpdating(true);
    try {
      const updated = await updateAlert(alert.id, { status: nextStatus });
      setAlert(updated);
      toast.success(`Alert marked as ${nextStatus.replace('_', ' ')}`);
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to update alert status'));
    } finally {
      setIsUpdating(false);
    }
  };

  const handleGenerateExplanation = async () => {
    if (!alert) return;
    setIsGeneratingAI(true);
    try {
      const explanation = await getAlertExplanation(
        alert.id,
        Boolean(alert.ai_explanation)
      );
      setAlert({ ...alert, ai_explanation: explanation });
      toast.success('AI threat analysis generated');
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to generate AI explanation'));
    } finally {
      setIsGeneratingAI(false);
    }
  };

  const handleEscalateToIncident = async () => {
    if (!alert) return;
    setIsUpdating(true);
    try {
      const incident = await createIncident({
        title: `Escalated: ${alert.title}`,
        description: alert.description,
        severity: alert.severity,
        alert_ids: [alert.id],
        event_ids: alert.event_id ? [alert.event_id] : undefined,
      });
      await updateAlert(alert.id, { status: 'escalated' });
      toast.success('Escalated to Incident Response');
      navigate(`/incidents/${incident.id}`);
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to escalate alert to incident'));
    } finally {
      setIsUpdating(false);
    }
  };

  if (isLoading) {
    return (
      <div className="py-24">
        <LoadingSpinner size="lg" label="Loading Alert Telemetry..." />
      </div>
    );
  }

  if (error || !alert) {
    return (
      <div className="space-y-4">
        <Link to="/alerts" className="cyber-btn-secondary inline-flex">
          <ArrowLeft className="w-4 h-4" />
          Back to Alerts
        </Link>
        <div className="cyber-card p-8 text-center border-red-500/30">
          <AlertTriangle className="w-10 h-10 text-amber-400 mx-auto mb-3" />
          <h3 className="text-lg font-semibold text-white">Alert Unavailable</h3>
          <p className="text-sm text-gray-400 mt-1 max-w-md mx-auto">
            {error || 'The requested alert could not be retrieved.'}
          </p>
          <button onClick={loadAlert} className="cyber-btn-primary mt-4">
            Retry
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header & Actions */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <Link to="/alerts" className="cyber-btn-secondary py-2 px-3 mt-0.5">
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-xl font-bold text-white">{alert.title}</h2>
              <AlertBadge severity={alert.severity} size="md" pulse />
              <StatusBadge status={alert.status} />
            </div>
            <p className="text-xs font-mono text-gray-400 mt-1">
              Alert ID: {alert.id} &bull; Detected{' '}
              {(() => {
                try {
                  return format(new Date(alert.created_at), 'PPpp');
                } catch {
                  return alert.created_at;
                }
              })()}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={alert.status}
            disabled={isUpdating}
            onChange={(e) => handleStatusChange(e.target.value as AlertStatus)}
            className="cyber-select"
            aria-label="Update alert status"
          >
            {STATUS_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                Status: {opt.label}
              </option>
            ))}
          </select>

          <button
            disabled={isGeneratingAI}
            onClick={handleGenerateExplanation}
            className="cyber-btn-secondary border-cyan-500/40 text-cyan-300 hover:bg-cyan-500/10"
          >
            <Sparkles className="w-4 h-4" />
            {alert.ai_explanation ? 'Refresh AI Analysis' : 'Generate Explanation'}
          </button>

          <button
            disabled={isUpdating}
            onClick={() => handleStatusChange('resolved')}
            className="cyber-btn-primary"
          >
            <CheckCircle2 className="w-4 h-4" />
            Resolve
          </button>

          <button
            disabled={isUpdating}
            onClick={() => handleStatusChange('false_positive')}
            className="cyber-btn-secondary"
          >
            <ShieldOff className="w-4 h-4" />
            False Positive
          </button>

          <button
            disabled={isUpdating}
            onClick={handleEscalateToIncident}
            className="cyber-btn-danger"
          >
            <Flame className="w-4 h-4" />
            Escalate Incident
          </button>
        </div>
      </div>

      {/* Overview Row: Description + Risk Gauge */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="cyber-card p-6 lg:col-span-2 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-gray-400">
              Detection Summary
            </h3>
            <MitreAttackBadge
              tactic={alert.mitre_tactic}
              technique={alert.mitre_technique}
              techniqueId={alert.mitre_technique_id}
            />
          </div>

          <p className="text-sm text-gray-200 leading-relaxed">
            {alert.description}
          </p>

          <div className="pt-4 border-t border-gray-800 grid grid-cols-2 sm:grid-cols-4 gap-4 text-sm">
            <div>
              <span className="text-xs text-gray-500 block">Source IP</span>
              <span className="font-mono text-cyan-300">
                {alert.source_ip || alert.event?.source_ip || '—'}
              </span>
            </div>
            <div>
              <span className="text-xs text-gray-500 block">Destination IP</span>
              <span className="font-mono text-gray-200">
                {alert.destination_ip || alert.event?.destination_ip || '—'}
              </span>
            </div>
            <div>
              <span className="text-xs text-gray-500 block">Affected Host</span>
              <span className="font-mono text-gray-200">
                {alert.hostname || alert.event?.hostname || '—'}
              </span>
            </div>
            <div>
              <span className="text-xs text-gray-500 block">Detection Rule</span>
              <span className="font-mono text-emerald-300">
                {alert.rule_name || 'AI Correlation'}
              </span>
            </div>
          </div>

          {(alert.event_id || alert.event) && (
            <div className="pt-4 border-t border-gray-800 flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs text-gray-400">
                <Activity className="w-4 h-4 text-cyan-400" />
                <span>
                  Triggered by Event{' '}
                  <strong className="font-mono text-gray-200">
                    {alert.event_id || alert.event?.id}
                  </strong>
                </span>
              </div>
              <Link
                to={`/events/${alert.event_id || alert.event?.id}`}
                className="text-xs font-medium text-emerald-400 hover:underline"
              >
                Inspect Triggering Event &rarr;
              </Link>
            </div>
          )}
        </div>

        {/* Risk Score Gauge Card */}
        <div className="cyber-card p-6 flex flex-col items-center justify-center">
          <RiskScoreGauge score={alert.risk_score} size="lg" label="Threat Risk" />
          <p className="text-xs text-gray-400 text-center mt-4 max-w-xs">
            Computed from rule confidence, asset criticality, and behavioral anomaly heuristics.
          </p>
        </div>
      </div>

      {/* AI Explanation Panel */}
      <AIExplanation
        explanation={alert.ai_explanation}
        isGenerating={isGeneratingAI}
        onGenerate={handleGenerateExplanation}
      />
    </div>
  );
};

export default AlertDetail;
