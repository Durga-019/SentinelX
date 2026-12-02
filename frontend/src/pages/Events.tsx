import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { format } from 'date-fns';
import {
  AlertTriangle,
  ExternalLink,
  Filter,
  RefreshCw,
  Search,
  X,
} from 'lucide-react';
import AlertBadge from '../components/AlertBadge';
import DataTable, { Column } from '../components/DataTable';
import { getErrorMessage } from '../services/api';
import { getEvents } from '../services/events';
import type { SecurityEvent, Severity } from '../types';

export const Events: React.FC = () => {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 15;

  const [search, setSearch] = useState('');
  const [eventType, setEventType] = useState('');
  const [severity, setSeverity] = useState<Severity | ''>('');
  const [sourceIp, setSourceIp] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  const fetchEvents = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const res = await getEvents({
        page,
        page_size: pageSize,
        search: search.trim() || undefined,
        event_type: eventType.trim() || undefined,
        severity,
        source_ip: sourceIp.trim() || undefined,
        start_date: startDate || undefined,
        end_date: endDate || undefined,
      });
      setEvents(res.items || []);
      setTotal(res.total ?? res.items.length);
    } catch (err) {
      setError(getErrorMessage(err, 'Failed to fetch security events.'));
      setEvents([]);
      setTotal(0);
    } finally {
      setIsLoading(false);
    }
  }, [page, search, eventType, severity, sourceIp, startDate, endDate]);

  useEffect(() => {
    fetchEvents();
  }, [fetchEvents]);

  const handleClearFilters = () => {
    setSearch('');
    setEventType('');
    setSeverity('');
    setSourceIp('');
    setStartDate('');
    setEndDate('');
    setPage(1);
  };

  const columns: Column<SecurityEvent>[] = [
    {
      key: 'timestamp',
      header: 'Timestamp',
      sortable: true,
      sortValue: (row) => new Date(row.timestamp).getTime() || 0,
      render: (row) => (
        <span className="font-mono text-xs text-gray-300 whitespace-nowrap">
          {(() => {
            try {
              return format(new Date(row.timestamp), 'yyyy-MM-dd HH:mm:ss');
            } catch {
              return row.timestamp;
            }
          })()}
        </span>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      sortable: true,
      render: (row) => <AlertBadge severity={row.severity} />,
    },
    {
      key: 'event_type',
      header: 'Event Type',
      sortable: true,
      render: (row) => (
        <span className="font-medium text-white">{row.event_type}</span>
      ),
    },
    {
      key: 'source_ip',
      header: 'Source IP',
      sortable: true,
      render: (row) => (
        <span className="font-mono text-xs text-cyan-300">{row.source_ip}</span>
      ),
    },
    {
      key: 'hostname',
      header: 'Host / User',
      render: (row) => (
        <div className="text-xs">
          <p className="text-gray-200">{row.hostname || '—'}</p>
          {row.username && (
            <p className="text-gray-500 font-mono">{row.username}</p>
          )}
        </div>
      ),
    },
    {
      key: 'message',
      header: 'Message',
      render: (row) => (
        <p className="text-xs text-gray-300 line-clamp-2 max-w-md">
          {row.message}
        </p>
      ),
    },
    {
      key: 'actions',
      header: '',
      render: (row) => (
        <Link
          to={`/events/${row.id}`}
          onClick={(e) => e.stopPropagation()}
          className="inline-flex items-center gap-1 text-xs text-emerald-400 hover:text-emerald-300 font-medium"
        >
          Inspect
          <ExternalLink className="w-3.5 h-3.5" />
        </Link>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Security Events</h2>
          <p className="text-sm text-gray-400">
            Search, filter, and inspect normalized telemetry logs across your infrastructure
          </p>
        </div>
        <button onClick={fetchEvents} className="cyber-btn-secondary">
          <RefreshCw className="w-4 h-4" />
          Refresh
        </button>
      </div>

      {/* Filters Panel */}
      <div className="cyber-card p-4 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-gray-400">
            <Filter className="w-3.5 h-3.5 text-emerald-400" />
            Event Filters
          </div>
          <button
            onClick={handleClearFilters}
            className="inline-flex items-center gap-1 text-xs text-gray-400 hover:text-white"
          >
            <X className="w-3.5 h-3.5" />
            Reset
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
          <div className="relative lg:col-span-2">
            <Search className="w-4 h-4 text-gray-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search message, hostname, user..."
              className="cyber-input pl-9 py-2"
            />
          </div>

          <input
            type="text"
            value={eventType}
            onChange={(e) => {
              setEventType(e.target.value);
              setPage(1);
            }}
            placeholder="Event type (e.g. ssh_fail)"
            className="cyber-input py-2"
          />

          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value as Severity | '');
              setPage(1);
            }}
            className="cyber-select"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>

          <input
            type="text"
            value={sourceIp}
            onChange={(e) => {
              setSourceIp(e.target.value);
              setPage(1);
            }}
            placeholder="Source IP (e.g. 10.0.0.5)"
            className="cyber-input py-2 font-mono"
          />

          <div className="flex gap-2">
            <input
              type="date"
              value={startDate}
              onChange={(e) => {
                setStartDate(e.target.value);
                setPage(1);
              }}
              className="cyber-input py-2 text-xs"
              title="Start date"
            />
            <input
              type="date"
              value={endDate}
              onChange={(e) => {
                setEndDate(e.target.value);
                setPage(1);
              }}
              className="cyber-input py-2 text-xs"
              title="End date"
            />
          </div>
        </div>
      </div>

      {/* Error State */}
      {error && (
        <div className="cyber-card p-4 border-amber-500/40 bg-amber-500/5 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-400 flex-shrink-0" />
            <p className="text-sm text-amber-200">{error}</p>
          </div>
          <button onClick={fetchEvents} className="cyber-btn-secondary text-xs py-1.5">
            Retry
          </button>
        </div>
      )}

      {/* Events Table with Expandable Raw Data */}
      <DataTable
        data={events}
        columns={columns}
        keyExtractor={(row) => row.id}
        isLoading={isLoading}
        page={page}
        pageSize={pageSize}
        totalItems={total}
        onPageChange={setPage}
        onRowClick={(row) => navigate(`/events/${row.id}`)}
        emptyTitle="No security events match your query"
        emptyDescription="Try clearing active filters or upload security log files via the Log Upload page."
        renderExpandedRow={(row) => (
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-emerald-400 font-mono">
                Raw Event Payload
              </span>
              <Link
                to={`/events/${row.id}`}
                className="text-xs text-cyan-400 hover:underline"
              >
                Open Full Event View &rarr;
              </Link>
            </div>
            <pre className="p-3 rounded-lg bg-[#070b14] border border-gray-800 text-xs font-mono text-gray-300 overflow-x-auto max-h-64">
              {typeof row.raw_data === 'string'
                ? row.raw_data
                : JSON.stringify(row.raw_data, null, 2)}
            </pre>
          </div>
        )}
      />
    </div>
  );
};

export default Events;
