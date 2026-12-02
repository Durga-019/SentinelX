import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { format } from 'date-fns';
import toast from 'react-hot-toast';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Filter,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import AlertBadge, { StatusBadge } from '../components/AlertBadge';
import DataTable, { Column } from '../components/DataTable';
import MitreAttackBadge from '../components/MitreAttackBadge';
import { bulkUpdateAlerts, getAlerts } from '../services/alerts';
import { getErrorMessage } from '../services/api';
import type { Alert, AlertStatus, Severity } from '../types';

export const Alerts: React.FC = () => {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 15;

  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState<Severity | ''>('');
  const [status, setStatus] = useState<AlertStatus | ''>('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isUpdatingBulk, setIsUpdatingBulk] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const navigate = useNavigate();

  const fetchAlerts = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const res = await getAlerts({
        page,
        page_size: pageSize,
        search: search.trim() || undefined,
        severity,
        status,
        start_date: startDate || undefined,
        end_date: endDate || undefined,
      });
      setAlerts(res.items || []);
      setTotal(res.total ?? res.items.length);
    } catch (err) {
      setError(getErrorMessage(err, 'Failed to load security alerts.'));
      setAlerts([]);
      setTotal(0);
    } finally {
      setIsLoading(false);
    }
  }, [page, search, severity, status, startDate, endDate]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  const handleBulkStatus = async (nextStatus: AlertStatus) => {
    if (selectedIds.length === 0) return;
    setIsUpdatingBulk(true);
    try {
      await bulkUpdateAlerts(selectedIds, { status: nextStatus });
      toast.success(`Updated ${selectedIds.length} alert(s) to ${nextStatus.replace('_', ' ')}`);
      setSelectedIds([]);
      await fetchAlerts();
    } catch (err) {
      toast.error(getErrorMessage(err, 'Bulk update failed'));
    } finally {
      setIsUpdatingBulk(false);
    }
  };

  const handleClearFilters = () => {
    setSearch('');
    setSeverity('');
    setStatus('');
    setStartDate('');
    setEndDate('');
    setPage(1);
  };

  const columns: Column<Alert>[] = [
    {
      key: 'title',
      header: 'Alert Title',
      sortable: true,
      render: (row) => (
        <div>
          <p className="font-semibold text-white">{row.title}</p>
          <p className="text-xs text-gray-400 line-clamp-1 mt-0.5">
            {row.description}
          </p>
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
      key: 'risk_score',
      header: 'Risk',
      sortable: true,
      sortValue: (row) => row.risk_score ?? 0,
      render: (row) => (
        <span className="font-mono font-semibold text-sm text-amber-300">
          {row.risk_score}/100
        </span>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      render: (row) => <StatusBadge status={row.status} />,
    },
    {
      key: 'mitre_tactic',
      header: 'MITRE Mapping',
      render: (row) =>
        row.mitre_tactic || row.mitre_technique ? (
          <MitreAttackBadge
            tactic={row.mitre_tactic}
            technique={row.mitre_technique}
            techniqueId={row.mitre_technique_id}
          />
        ) : (
          <span className="text-xs text-gray-500">—</span>
        ),
    },
    {
      key: 'created_at',
      header: 'Detected',
      sortable: true,
      sortValue: (row) => new Date(row.created_at).getTime() || 0,
      render: (row) => (
        <span className="font-mono text-xs text-gray-400 whitespace-nowrap">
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
    {
      key: 'inspect',
      header: '',
      render: (row) => (
        <Link
          to={`/alerts/${row.id}`}
          onClick={(e) => e.stopPropagation()}
          className="inline-flex items-center gap-1 text-xs text-emerald-400 hover:text-emerald-300 font-medium"
        >
          Triage
          <ExternalLink className="w-3.5 h-3.5" />
        </Link>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Security Alerts</h2>
          <p className="text-sm text-gray-400">
            Prioritize detections by risk score, inspect AI explanations, and manage triage state
          </p>
        </div>
        <button onClick={fetchAlerts} className="cyber-btn-secondary">
          <RefreshCw className="w-4 h-4" />
          Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="cyber-card p-4 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-gray-400">
            <Filter className="w-3.5 h-3.5 text-emerald-400" />
            Alert Filters
          </div>
          <button
            onClick={handleClearFilters}
            className="inline-flex items-center gap-1 text-xs text-gray-400 hover:text-white"
          >
            <X className="w-3.5 h-3.5" />
            Reset
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          <div className="relative lg:col-span-2">
            <Search className="w-4 h-4 text-gray-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search alert title, IP, rule..."
              className="cyber-input pl-9 py-2"
            />
          </div>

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

          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value as AlertStatus | '');
              setPage(1);
            }}
            className="cyber-select"
          >
            <option value="">All Statuses</option>
            <option value="new">New</option>
            <option value="investigating">Investigating</option>
            <option value="escalated">Escalated</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>

          <div className="flex gap-2">
            <input
              type="date"
              value={startDate}
              onChange={(e) => {
                setStartDate(e.target.value);
                setPage(1);
              }}
              className="cyber-input py-2 text-xs"
              title="From date"
            />
            <input
              type="date"
              value={endDate}
              onChange={(e) => {
                setEndDate(e.target.value);
                setPage(1);
              }}
              className="cyber-input py-2 text-xs"
              title="To date"
            />
          </div>
        </div>
      </div>

      {/* Bulk Action Bar */}
      {selectedIds.length > 0 && (
        <div className="cyber-card px-4 py-3 border-emerald-500/40 bg-emerald-500/5 flex flex-wrap items-center justify-between gap-3">
          <span className="text-sm font-medium text-emerald-300">
            {selectedIds.length} alert(s) selected
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <button
              disabled={isUpdatingBulk}
              onClick={() => handleBulkStatus('investigating')}
              className="cyber-btn-secondary py-1.5 px-3 text-xs"
            >
              Mark Investigating
            </button>
            <button
              disabled={isUpdatingBulk}
              onClick={() => handleBulkStatus('resolved')}
              className="cyber-btn-primary py-1.5 px-3 text-xs"
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              Resolve Selected
            </button>
            <button
              disabled={isUpdatingBulk}
              onClick={() => handleBulkStatus('false_positive')}
              className="cyber-btn-secondary py-1.5 px-3 text-xs text-gray-300"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              False Positive
            </button>
          </div>
        </div>
      )}

      {/* Error State */}
      {error && (
        <div className="cyber-card p-4 border-amber-500/40 bg-amber-500/5 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-400 flex-shrink-0" />
            <p className="text-sm text-amber-200">{error}</p>
          </div>
          <button onClick={fetchAlerts} className="cyber-btn-secondary text-xs py-1.5">
            Retry
          </button>
        </div>
      )}

      {/* Alerts DataTable */}
      <DataTable
        data={alerts}
        columns={columns}
        keyExtractor={(row) => row.id}
        isLoading={isLoading}
        selectable
        selectedKeys={selectedIds}
        onSelectionChange={setSelectedIds}
        page={page}
        pageSize={pageSize}
        totalItems={total}
        onPageChange={setPage}
        onRowClick={(row) => navigate(`/alerts/${row.id}`)}
        emptyTitle="No security alerts found"
        emptyDescription="No alerts match the current criteria. Upload security logs or relax filters to review detections."
      />
    </div>
  );
};

export default Alerts;
