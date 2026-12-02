import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { format } from 'date-fns';
import toast from 'react-hot-toast';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  Copy,
  Globe,
  Server,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import AlertBadge, { StatusBadge } from '../components/AlertBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import MitreAttackBadge from '../components/MitreAttackBadge';
import { getErrorMessage } from '../services/api';
import { getEvent } from '../services/events';
import type { SecurityEvent } from '../types';

export const EventDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [event, setEvent] = useState<SecurityEvent | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const loadEvent = useCallback(async () => {
    if (!id) return;
    setIsLoading(true);
    setError(null);
    try {
      const data = await getEvent(id);
      setEvent(data);
    } catch (err) {
      setError(getErrorMessage(err, 'Unable to load security event details.'));
    } finally {
      setIsLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadEvent();
  }, [loadEvent]);

  const rawText = event
    ? typeof event.raw_data === 'string'
      ? event.raw_data
      : JSON.stringify(event.raw_data, null, 2)
    : '';

  const handleCopyRaw = async () => {
    try {
      await navigator.clipboard.writeText(rawText);
      setCopied(true);
      toast.success('Raw payload copied to clipboard');
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.error('Clipboard copy failed');
    }
  };

  if (isLoading) {
    return (
      <div className="py-24">
        <LoadingSpinner size="lg" label="Loading Event Record..." />
      </div>
    );
  }

  if (error || !event) {
    return (
      <div className="space-y-4">
        <Link to="/events" className="cyber-btn-secondary inline-flex">
          <ArrowLeft className="w-4 h-4" />
          Back to Events
        </Link>
        <div className="cyber-card p-8 text-center border-red-500/30">
          <AlertTriangle className="w-10 h-10 text-amber-400 mx-auto mb-3" />
          <h3 className="text-lg font-semibold text-white">Event Unavailable</h3>
          <p className="text-sm text-gray-400 mt-1 max-w-md mx-auto">
            {error || 'The requested security event could not be found.'}
          </p>
          <button onClick={loadEvent} className="cyber-btn-primary mt-4">
            Retry
          </button>
        </div>
      </div>
    );
  }

  const formattedTimestamp = (() => {
    try {
      return format(new Date(event.timestamp), 'PPpp');
    } catch {
      return event.timestamp;
    }
  })();

  return (
    <div className="space-y-6">
      {/* Top Navigation & Title */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Link to="/events" className="cyber-btn-secondary py-2 px-3">
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-xl font-bold text-white">{event.event_type}</h2>
              <AlertBadge severity={event.severity} size="md" pulse />
            </div>
            <p className="text-xs font-mono text-gray-400 mt-1">
              Event ID: {event.id} &bull; {formattedTimestamp}
            </p>
          </div>
        </div>

        <MitreAttackBadge
          tactic={event.mitre_tactic}
          technique={event.mitre_technique}
        />
      </div>

      {/* Message Summary */}
      <div className="cyber-card p-5">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-400 mb-2">
          Event Message
        </h3>
        <p className="text-sm text-gray-100 leading-relaxed font-mono bg-gray-950/70 p-4 rounded-lg border border-gray-800">
          {event.message}
        </p>
      </div>

      {/* Normalized Fields Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="cyber-card p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300">
            <Globe className="w-4 h-4" />
            <h3>Network Telemetry</h3>
          </div>
          <dl className="grid grid-cols-2 gap-4 text-sm">
            <div>
              <dt className="text-xs text-gray-500">Source IP</dt>
              <dd className="font-mono text-cyan-300 mt-0.5">
                {event.source_ip || '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-gray-500">Source Port</dt>
              <dd className="font-mono text-gray-200 mt-0.5">
                {event.source_port ?? '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-gray-500">Destination IP</dt>
              <dd className="font-mono text-gray-200 mt-0.5">
                {event.destination_ip || '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-gray-500">Destination Port</dt>
              <dd className="font-mono text-gray-200 mt-0.5">
                {event.destination_port ?? '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-gray-500">Protocol</dt>
              <dd className="font-mono uppercase text-gray-200 mt-0.5">
                {event.protocol || '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-gray-500">Log Format</dt>
              <dd className="font-mono uppercase text-gray-200 mt-0.5">
                {event.log_format || '—'}
              </dd>
            </div>
          </dl>
        </div>

        <div className="cyber-card p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
            <Server className="w-4 h-4" />
            <h3>Host &amp; Identity Context</h3>
          </div>
          <dl className="grid grid-cols-2 gap-4 text-sm">
            <div>
              <dt className="text-xs text-gray-500">Hostname</dt>
              <dd className="font-mono text-gray-200 mt-0.5">
                {event.hostname || '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-gray-500">Username</dt>
              <dd className="font-mono text-gray-200 mt-0.5">
                {event.username || '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-gray-500">Process Name</dt>
              <dd className="font-mono text-gray-200 mt-0.5">
                {event.process_name || '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-gray-500">Action / Outcome</dt>
              <dd className="font-mono text-gray-200 mt-0.5">
                {event.action || event.outcome || '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-gray-500">Risk Score</dt>
              <dd className="font-mono text-amber-300 mt-0.5">
                {event.risk_score !== undefined ? `${event.risk_score}/100` : '—'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-gray-500">Tags</dt>
              <dd className="flex flex-wrap gap-1 mt-1">
                {event.tags && event.tags.length > 0 ? (
                  event.tags.map((tag) => (
                    <span
                      key={tag}
                      className="px-2 py-0.5 rounded bg-gray-800 text-xs font-mono text-gray-300"
                    >
                      {tag}
                    </span>
                  ))
                ) : (
                  <span className="text-gray-500">—</span>
                )}
              </dd>
            </div>
          </dl>
        </div>
      </div>

      {/* Related Alerts */}
      <div className="cyber-card p-5">
        <div className="flex items-center gap-2 text-sm font-semibold text-white mb-4">
          <ShieldAlert className="w-4 h-4 text-amber-400" />
          <h3>Related Alerts</h3>
        </div>
        {!event.related_alerts || event.related_alerts.length === 0 ? (
          <p className="text-sm text-gray-500">
            No alerts have been linked directly to this event.
          </p>
        ) : (
          <div className="space-y-2.5">
            {event.related_alerts.map((alert) => (
              <Link
                key={alert.id}
                to={`/alerts/${alert.id}`}
                className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-lg bg-gray-950/70 border border-gray-800 hover:border-emerald-500/40 transition-colors"
              >
                <div className="flex items-center gap-3">
                  <AlertBadge severity={alert.severity} />
                  <span className="text-sm font-medium text-white">
                    {alert.title}
                  </span>
                </div>
                <StatusBadge status={alert.status} />
              </Link>
            ))}
          </div>
        )}
      </div>

      {/* Raw Data Viewer */}
      <div className="cyber-card p-5">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Terminal className="w-4 h-4 text-emerald-400" />
            <h3>Raw Log Data</h3>
          </div>
          <button
            onClick={handleCopyRaw}
            className="cyber-btn-secondary py-1.5 px-3 text-xs"
          >
            {copied ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-400" />
                Copied
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                Copy Raw
              </>
            )}
          </button>
        </div>
        <pre className="p-4 rounded-xl bg-[#050811] border border-gray-800 text-xs font-mono text-emerald-300/90 overflow-x-auto max-h-96">
          {rawText || '{}'}
        </pre>
      </div>
    </div>
  );
};

export default EventDetail;
