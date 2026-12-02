import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { format } from 'date-fns';
import toast from 'react-hot-toast';
import {
  AlertTriangle,
  Columns,
  Flame,
  Plus,
  RefreshCw,
  Table as TableIcon,
  UserCheck,
  X,
} from 'lucide-react';
import AlertBadge, { StatusBadge } from '../components/AlertBadge';
import DataTable, { Column } from '../components/DataTable';
import LoadingSpinner from '../components/LoadingSpinner';
import { getErrorMessage } from '../services/api';
import { createIncident, getIncidents } from '../services/incidents';
import type { Incident, IncidentStatus, Severity } from '../types';

const KANBAN_COLUMNS: { status: IncidentStatus; label: string; accent: string }[] = [
  { status: 'open', label: 'Open', accent: 'border-t-red-500' },
  { status: 'investigating', label: 'Investigating', accent: 'border-t-amber-500' },
  { status: 'contained', label: 'Contained', accent: 'border-t-blue-500' },
  { status: 'resolved', label: 'Resolved', accent: 'border-t-emerald-500' },
];

export const Incidents: React.FC = () => {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [viewMode, setViewMode] = useState<'kanban' | 'table'>('kanban');
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('');
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newSeverity, setNewSeverity] = useState<Severity>('high');
  const [newAssignee, setNewAssignee] = useState('');
  const [isCreating, setIsCreating] = useState(false);

  const navigate = useNavigate();

  const fetchIncidents = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const res = await getIncidents({
        page_size: 100,
        severity: severityFilter,
      });
      setIncidents(res.items || []);
    } catch (err) {
      setError(getErrorMessage(err, 'Unable to load incidents.'));
      setIncidents([]);
    } finally {
      setIsLoading(false);
    }
  }, [severityFilter]);

  useEffect(() => {
    fetchIncidents();
  }, [fetchIncidents]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    setIsCreating(true);
    try {
      const created = await createIncident({
        title: newTitle.trim(),
        description: newDesc.trim() || 'Created from SentinelX Incident Response Console',
        severity: newSeverity,
        assigned_to: newAssignee.trim() || undefined,
      });
      toast.success('Incident created');
      setShowCreateModal(false);
      setNewTitle('');
      setNewDesc('');
      setNewAssignee('');
      navigate(`/incidents/${created.id}`);
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to create incident'));
    } finally {
      setIsCreating(false);
    }
  };

  const tableColumns: Column<Incident>[] = [
    {
      key: 'title',
      header: 'Incident',
      sortable: true,
      render: (row) => (
        <div>
          <p className="font-semibold text-white">{row.title}</p>
          <p className="text-xs text-gray-400 line-clamp-1">{row.description}</p>
        </div>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      sortable: true,
      render: (row) => <AlertBadge severity={row.severity} pulse />,
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      render: (row) => <StatusBadge status={row.status} />,
    },
    {
      key: 'assigned_analyst',
      header: 'Assigned Analyst',
      render: (row) => (
        <span className="text-xs text-gray-300 font-mono">
          {row.assigned_analyst || row.assigned_to || 'Unassigned'}
        </span>
      ),
    },
    {
      key: 'created_at',
      header: 'Opened',
      sortable: true,
      sortValue: (row) => new Date(row.created_at).getTime() || 0,
      render: (row) => (
        <span className="text-xs font-mono text-gray-400">
          {(() => {
            try {
              return format(new Date(row.created_at), 'MMM dd, HH:mm');
            } catch {
              return row.created_at;
            }
          })()}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Incident Response</h2>
          <p className="text-sm text-gray-400">
            Coordinate containment, investigation timelines, and automated response actions
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as Severity | '')}
            className="cyber-select"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <div className="inline-flex rounded-lg bg-gray-900 border border-gray-800 p-0.5">
            <button
              onClick={() => setViewMode('kanban')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
                viewMode === 'kanban'
                  ? 'bg-emerald-500/20 text-emerald-300'
                  : 'text-gray-400 hover:text-white'
              }`}
            >
              <Columns className="w-3.5 h-3.5" />
              Board
            </button>
            <button
              onClick={() => setViewMode('table')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
                viewMode === 'table'
                  ? 'bg-emerald-500/20 text-emerald-300'
                  : 'text-gray-400 hover:text-white'
              }`}
            >
              <TableIcon className="w-3.5 h-3.5" />
              Table
            </button>
          </div>

          <button onClick={fetchIncidents} className="cyber-btn-secondary">
            <RefreshCw className="w-4 h-4" />
          </button>

          <button
            onClick={() => setShowCreateModal(true)}
            className="cyber-btn-primary"
          >
            <Plus className="w-4 h-4" />
            New Incident
          </button>
        </div>
      </div>

      {/* Error State */}
      {error && (
        <div className="cyber-card p-4 border-amber-500/40 bg-amber-500/5 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-400 flex-shrink-0" />
            <p className="text-sm text-amber-200">{error}</p>
          </div>
          <button onClick={fetchIncidents} className="cyber-btn-secondary text-xs py-1.5">
            Retry
          </button>
        </div>
      )}

      {/* Board or Table */}
      {isLoading ? (
        <div className="py-20">
          <LoadingSpinner label="Loading Incident Workspace..." />
        </div>
      ) : viewMode === 'table' ? (
        <DataTable
          data={incidents}
          columns={tableColumns}
          keyExtractor={(row) => row.id}
          searchable
          searchPlaceholder="Filter incidents..."
          onRowClick={(row) => navigate(`/incidents/${row.id}`)}
          emptyTitle="No incidents recorded"
          emptyDescription="Create a new incident or escalate an active alert to begin tracking response actions."
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          {KANBAN_COLUMNS.map((col) => {
            const items = incidents.filter(
              (inc) =>
                inc.status === col.status ||
                (col.status === 'resolved' && inc.status === 'closed')
            );

            return (
              <div
                key={col.status}
                className={`cyber-card border-t-2 ${col.accent} p-4 flex flex-col min-h-[340px]`}
              >
                <div className="flex items-center justify-between mb-4 pb-2.5 border-b border-gray-800">
                  <h3 className="text-sm font-semibold text-white">
                    {col.label}
                  </h3>
                  <span className="px-2 py-0.5 rounded-full text-xs font-mono bg-gray-800 text-gray-300">
                    {items.length}
                  </span>
                </div>

                {items.length === 0 ? (
                  <div className="flex-1 flex flex-col items-center justify-center text-center py-8 border border-dashed border-gray-800/80 rounded-lg px-3">
                    <Flame className="w-6 h-6 text-gray-700 mb-2" />
                    <p className="text-xs text-gray-500">
                      No {col.label.toLowerCase()} incidents
                    </p>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {items.map((inc) => (
                      <Link
                        key={inc.id}
                        to={`/incidents/${inc.id}`}
                        className="block p-3.5 rounded-xl bg-gray-950/80 border border-gray-800 hover:border-emerald-500/40 transition-all"
                      >
                        <div className="flex items-center justify-between gap-2 mb-2">
                          <AlertBadge severity={inc.severity} pulse />
                          <span className="text-[11px] font-mono text-gray-500">
                            {(() => {
                              try {
                                return format(new Date(inc.created_at), 'MMM dd');
                              } catch {
                                return '';
                              }
                            })()}
                          </span>
                        </div>
                        <h4 className="text-sm font-semibold text-white line-clamp-2 mb-1.5">
                          {inc.title}
                        </h4>
                        <p className="text-xs text-gray-400 line-clamp-2 mb-3">
                          {inc.description}
                        </p>
                        <div className="flex items-center justify-between text-[11px] text-gray-400 pt-2 border-t border-gray-800/70">
                          <span className="inline-flex items-center gap-1 font-mono">
                            <UserCheck className="w-3 h-3 text-cyan-400" />
                            {inc.assigned_analyst || inc.assigned_to || 'Unassigned'}
                          </span>
                          {inc.actions && inc.actions.length > 0 && (
                            <span className="font-mono text-emerald-400">
                              {inc.actions.length} action(s)
                            </span>
                          )}
                        </div>
                      </Link>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Create Incident Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="cyber-card w-full max-w-lg p-6 border-gray-700 shadow-2xl">
            <div className="flex items-center justify-between pb-3 mb-4 border-b border-gray-800">
              <h3 className="text-lg font-semibold text-white">
                Create Security Incident
              </h3>
              <button
                onClick={() => setShowCreateModal(false)}
                className="p-1 text-gray-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleCreate} className="space-y-4">
              <div>
                <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
                  Incident Title
                </label>
                <input
                  type="text"
                  required
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="e.g. Suspected Credential Stuffing on VPN Gateway"
                  className="cyber-input"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
                    Severity
                  </label>
                  <select
                    value={newSeverity}
                    onChange={(e) => setNewSeverity(e.target.value as Severity)}
                    className="cyber-select w-full py-2.5"
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
                    Assigned Analyst
                  </label>
                  <input
                    type="text"
                    value={newAssignee}
                    onChange={(e) => setNewAssignee(e.target.value)}
                    placeholder="analyst@sentinelx.sec"
                    className="cyber-input"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
                  Description
                </label>
                <textarea
                  rows={4}
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                  placeholder="Initial scope, affected endpoints, and containment notes..."
                  className="cyber-input"
                />
              </div>

              <div className="flex justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="cyber-btn-secondary"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isCreating}
                  className="cyber-btn-primary"
                >
                  {isCreating ? 'Creating...' : 'Create Incident'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};

export default Incidents;
