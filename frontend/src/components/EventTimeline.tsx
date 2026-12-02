import React from 'react';
import { Link } from 'react-router-dom';
import { format } from 'date-fns';
import {
  Activity,
  AlertTriangle,
  Globe,
  Server,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import type { SecurityEvent, Severity } from '../types';
import AlertBadge from './AlertBadge';

interface EventTimelineProps {
  events: SecurityEvent[];
  emptyMessage?: string;
}

const SEVERITY_RING: Record<Severity, string> = {
  critical: 'border-red-500/60 bg-red-500/15 text-red-400',
  high: 'border-orange-500/60 bg-orange-500/15 text-orange-400',
  medium: 'border-amber-500/60 bg-amber-500/15 text-amber-400',
  low: 'border-blue-500/60 bg-blue-500/15 text-blue-400',
  info: 'border-gray-600 bg-gray-800 text-gray-300',
};

function getEventIcon(eventType: string, severity: Severity) {
  const lower = eventType.toLowerCase();
  if (severity === 'critical') return ShieldAlert;
  if (lower.includes('auth') || lower.includes('login')) return Terminal;
  if (lower.includes('network') || lower.includes('firewall')) return Globe;
  if (lower.includes('process') || lower.includes('system')) return Server;
  if (severity === 'high') return AlertTriangle;
  return Activity;
}

export const EventTimeline: React.FC<EventTimelineProps> = ({
  events,
  emptyMessage = 'No correlated events recorded on this timeline.',
}) => {
  if (!events || events.length === 0) {
    return (
      <div className="py-8 text-center text-sm text-gray-400 border border-dashed border-gray-800 rounded-xl">
        {emptyMessage}
      </div>
    );
  }

  const sorted = [...events].sort(
    (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );

  return (
    <div className="relative pl-6 space-y-6 before:absolute before:left-[15px] before:top-2 before:bottom-2 before:w-px before:bg-gray-800">
      {sorted.map((event) => {
        const Icon = getEventIcon(event.event_type, event.severity);
        const ringClass = SEVERITY_RING[event.severity] || SEVERITY_RING.info;
        let formattedTime = event.timestamp;
        try {
          formattedTime = format(new Date(event.timestamp), 'MMM dd, yyyy HH:mm:ss');
        } catch {
          // Keep original timestamp string
        }

        return (
          <div key={event.id} className="relative">
            <div
              className={`absolute -left-6 w-8 h-8 rounded-full border flex items-center justify-center ${ringClass}`}
            >
              <Icon className="w-4 h-4" />
            </div>

            <div className="ml-4 p-4 rounded-xl bg-gray-950/70 border border-gray-800/90 hover:border-gray-700 transition-colors">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-2.5">
                  <Link
                    to={`/events/${event.id}`}
                    className="text-sm font-semibold text-white hover:text-emerald-400 transition-colors"
                  >
                    {event.event_type}
                  </Link>
                  <AlertBadge severity={event.severity} />
                </div>
                <span className="text-xs font-mono text-gray-400">
                  {formattedTime}
                </span>
              </div>

              <p className="text-sm text-gray-300 leading-relaxed mb-3">
                {event.message}
              </p>

              <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-gray-400 font-mono">
                <span>
                  Src: <strong className="text-cyan-300">{event.source_ip}</strong>
                </span>
                {event.destination_ip && (
                  <span>
                    Dst:{' '}
                    <strong className="text-gray-200">
                      {event.destination_ip}
                    </strong>
                  </span>
                )}
                {event.hostname && (
                  <span>
                    Host: <strong className="text-gray-200">{event.hostname}</strong>
                  </span>
                )}
                {event.username && (
                  <span>
                    User: <strong className="text-gray-200">{event.username}</strong>
                  </span>
                )}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
};

export default EventTimeline;
