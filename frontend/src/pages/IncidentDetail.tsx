import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { format } from 'date-fns';
import toast from 'react-hot-toast';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Link2,
  Plus,
  ShieldCheck,
  UserCheck,
  Zap,
} from 'lucide-react';
import AlertBadge, { StatusBadge } from '../components/AlertBadge';
import EventTimeline from '../components/EventTimeline';
import LoadingSpinner from '../components/LoadingSpinner';
import { getErrorMessage } from '../services/api';
import {
  approveResponseAction,
  createResponseAction,
  getIncident,
  linkEventsToIncident,
  updateIncident,
} from '../services/incidents';
import type { Incident, IncidentStatus } from '../types';

const STATUS_OPTIONS: { value: IncidentStatus; label: string }[] = [
  { value: 'open', label: 'Open' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'contained', label: 'Contained' },
  { value: 'resolved', label: 'Resolved' },
  { value: 'closed', label: 'Closed' },
];

export const IncidentDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [incident, setIncident] = useState<Incident | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [isMutating, setIsMutating] = useState(false);

  const [eventIdInput, setEventIdInput] = useState('');
  const [actionTitle, setActionTitle] = useState('');
  const [actionType, setActionType] = useState('block_ip');
  const [actionTarget, setActionTarget] = useState('');
  const [actionDesc, setActionDesc] = useState('');
  const [showActionForm, setShowActionForm] = useState(false);

  const loadIncident = useCallback(async () => {
    if (!id) return;
    setIsLoading(true);
    setError(null);
    try {
      const data = await getIncident(id);
      setIncident(data);
    } catch (err) {
      setError(getErrorMessage(err, 'Failed to load incident details.'));
    } finally {
      setIsLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadIncident();
  }, [loadIncident]);

  const handleStatusChange = async (nextStatus: IncidentStatus) => {
    if (!incident) return;
    setIsMutating(true);
    try {
      const updated = await updateIncident(incident.id, { status: nextStatus });
      setIncident(updated);
      toast.success(`Incident transitioned to ${nextStatus}`);
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to update status'));
    } finally {
      setIsMutating(false);
    }
  };

  const handleApproveAction = async (actionId: string) => {
    if (!incident) return;
    setIsMutating(true);
    try {
      await approveResponseAction(incident.id, actionId);
      toast.success('Response action approved and queued for execution');
      await loadIncident();
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to approve action'));
    } finally {
      setIsMutating(false);
    }
  };

  const handleProposeAction = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!incident || !actionTitle.trim()) return;
    setIsMutating(true);
    try {
      await createResponseAction(incident.id, {
        action_type: actionType,
        title: actionTitle.trim(),
        description: actionDesc.trim() || 'SOC containment action',
        target: actionTarget.trim() || undefined,
      });
      toast.success('Response action proposed');
      setShowActionForm(false);
      setActionTitle('');
      setActionTarget('');
      setActionDesc('');
      await loadIncident();
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to create response action'));
    } finally {
      setIsMutating(false);
    }
  };

  const handleLinkEvent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!incident || !eventIdInput.trim()) return;
    setIsMutating(true);
    try {
      const updated = await linkEventsToIncident(incident.id, [
        eventIdInput.trim(),
      ]);
      setIncident(updated);
      setEventIdInput('');
      toast.success('Security event linked to incident');
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to link event'));
    } finally {
      setIsMutating(false);
    }
  };

  if (isLoading) {
    return (
      <div className="py-24">
        <LoadingSpinner size="lg" label="Loading Incident Workspace..." />
      </div>
    );
  }

  if (error || !incident) {
    return (
      <div className="space-y-4">
        <Link to="/incidents" className="cyber-btn-secondary inline-flex">
          <ArrowLeft className="w-4 h-4" />
          Back to Incidents
        </Link>
        <div className="cyber-card p-8 text-center border-red-500/30">
          <AlertTriangle className="w-10 h-10 text-amber-400 mx-auto mb-3" />
          <h3 className="text-lg font-semibold text-white">Incident Unavailable</h3>
          <p className="text-sm text-gray-400 mt-1 max-w-md mx-auto">
            {error || 'The requested incident record could not be found.'}
          </p>
          <button onClick={loadIncident} className="cyber-btn-primary mt-4">
            Retry
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <Link to="/incidents" className="cyber-btn-secondary py-2 px-3 mt-0.5">
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-xl font-bold text-white">{incident.title}</h2>
              <AlertBadge severity={incident.severity} size="md" pulse />
              <StatusBadge status={incident.status} />
            </div>
            <p className="text-xs font-mono text-gray-400 mt-1">
              Incident ID: {incident.id} &bull; Opened{' '}
              {(() => {
                try {
                  return format(new Date(incident.created_at), 'PPpp');
                } catch {
                  return incident.created_at;
                }
              })()}
            </p>
          </div>
        </div>

        <select
          value={incident.status}
          disabled={isMutating}
          onChange={(e) => handleStatusChange(e.target.value as IncidentStatus)}
          className="cyber-select"
          aria-label="Incident status"
        >
          {STATUS_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              Stage: {opt.label}
            </option>
          ))}
        </select>
      </div>

      {/* Overview & Assigned Analyst */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="cyber-card p-6 lg:col-span-2 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-400">
            Incident Narrative &amp; Scope
          </h3>
          <p className="text-sm text-gray-200 leading-relaxed">
            {incident.description}
          </p>
        </div>

        <div className="cyber-card p-6 space-y-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-gray-400">
            <UserCheck className="w-4 h-4 text-emerald-400" />
            <span>Response Ownership</span>
          </div>
          <div>
            <span className="text-xs text-gray-500 block">Assigned Analyst</span>
            <p className="text-sm font-mono text-cyan-300 mt-0.5">
              {incident.assigned_analyst || incident.assigned_to || 'Unassigned'}
            </p>
          </div>
          <div>
            <span className="text-xs text-gray-500 block">Severity Level</span>
            <div className="mt-1">
              <AlertBadge severity={incident.severity} size="md" />
            </div>
          </div>
        </div>
      </div>

      {/* Response Actions */}
      <div className="cyber-card p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Zap className="w-5 h-5 text-amber-400" />
            <h3 className="text-base font-semibold text-white">
              Response Actions
            </h3>
          </div>
          <button
            onClick={() => setShowActionForm((prev) => !prev)}
            className="cyber-btn-secondary py-1.5 px-3 text-xs"
          >
            <Plus className="w-3.5 h-3.5" />
            Propose Action
          </button>
        </div>

        {showActionForm && (
          <form
            onSubmit={handleProposeAction}
            className="p-4 rounded-xl bg-gray-950/80 border border-gray-800 space-y-3"
          >
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <input
                type="text"
                required
                value={actionTitle}
                onChange={(e) => setActionTitle(e.target.value)}
                placeholder="Action title (e.g. Isolate Host)"
                className="cyber-input"
              />
              <select
                value={actionType}
                onChange={(e) => setActionType(e.target.value)}
                className="cyber-select"
              >
                <option value="block_ip">Block Source IP</option>
                <option value="isolate_host">Isolate Endpoint</option>
                <option value="disable_user">Disable User Account</option>
                <option value="revoke_token">Revoke Session Tokens</option>
              </select>
              <input
                type="text"
                value={actionTarget}
                onChange={(e) => setActionTarget(e.target.value)}
                placeholder="Target IP / Hostname"
                className="cyber-input font-mono"
              />
            </div>
            <input
              type="text"
              value={actionDesc}
              onChange={(e) => setActionDesc(e.target.value)}
              placeholder="Justification and containment impact..."
              className="cyber-input"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowActionForm(false)}
                className="cyber-btn-secondary py-1.5 text-xs"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={isMutating}
                className="cyber-btn-primary py-1.5 text-xs"
              >
                Submit Proposal
              </button>
            </div>
          </form>
        )}

        {!incident.actions || incident.actions.length === 0 ? (
          <p className="text-sm text-gray-500 border border-dashed border-gray-800 rounded-xl p-6 text-center">
            No containment or remediation actions have been queued for this incident.
          </p>
        ) : (
          <div className="space-y-3">
            {incident.actions.map((action) => (
              <div
                key={action.id}
                className="flex flex-wrap items-center justify-between gap-4 p-4 rounded-xl bg-gray-950/70 border border-gray-800"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-sm font-semibold text-white">
                      {action.title}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-gray-800 text-[11px] font-mono text-cyan-300">
                      {action.action_type}
                    </span>
                    <StatusBadge status={action.status} />
                  </div>
                  <p className="text-xs text-gray-400">{action.description}</p>
                  {action.target && (
                    <p className="text-xs font-mono text-gray-500">
                      Target: <span className="text-gray-300">{action.target}</span>
                    </p>
                  )}
                </div>

                {action.status === 'pending' ? (
                  <button
                    disabled={isMutating}
                    onClick={() => handleApproveAction(action.id)}
                    className="cyber-btn-primary py-1.5 px-3.5 text-xs"
                  >
                    <ShieldCheck className="w-4 h-4" />
                    Approve Action
                  </button>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-xs font-mono text-emerald-400">
                    <CheckCircle2 className="w-4 h-4" />
                    {action.status}
                  </span>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Linked Events Timeline */}
      <div className="cyber-card p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-white">
              Linked Events Timeline
            </h3>
            <p className="text-xs text-gray-400">
              Chronological sequence of security events associated with this incident
            </p>
          </div>

          <form onSubmit={handleLinkEvent} className="flex items-center gap-2">
            <input
              type="text"
              value={eventIdInput}
              onChange={(e) => setEventIdInput(e.target.value)}
              placeholder="Event ID to link..."
              className="cyber-input py-1.5 text-xs font-mono w-48"
            />
            <button
              type="submit"
              disabled={isMutating || !eventIdInput.trim()}
              className="cyber-btn-secondary py-1.5 px-3 text-xs"
            >
              <Link2 className="w-3.5 h-3.5" />
              Link Event
            </button>
          </form>
        </div>

        <EventTimeline events={incident.linked_events || []} />
      </div>
    </div>
  );
};

export default IncidentDetail;
