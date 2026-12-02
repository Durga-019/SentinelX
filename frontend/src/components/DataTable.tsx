import React, { useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Search,
} from 'lucide-react';
import LoadingSpinner from './LoadingSpinner';

export interface Column<T> {
  key: string;
  header: string;
  sortable?: boolean;
  className?: string;
  render: (row: T) => React.ReactNode;
  sortValue?: (row: T) => string | number;
}

interface DataTableProps<T> {
  data: T[];
  columns: Column<T>[];
  keyExtractor: (row: T) => string;
  isLoading?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  searchable?: boolean;
  searchPlaceholder?: string;
  searchFilter?: (row: T, query: string) => boolean;
  onRowClick?: (row: T) => void;
  selectable?: boolean;
  selectedKeys?: string[];
  onSelectionChange?: (keys: string[]) => void;
  renderExpandedRow?: (row: T) => React.ReactNode;
  page?: number;
  pageSize?: number;
  totalItems?: number;
  onPageChange?: (page: number) => void;
}

export function DataTable<T>({
  data,
  columns,
  keyExtractor,
  isLoading = false,
  emptyTitle = 'No records found',
  emptyDescription = 'Try adjusting your filters or check back once telemetry arrives.',
  searchable = false,
  searchPlaceholder = 'Filter table...',
  searchFilter,
  onRowClick,
  selectable = false,
  selectedKeys = [],
  onSelectionChange,
  renderExpandedRow,
  page,
  pageSize = 10,
  totalItems,
  onPageChange,
}: DataTableProps<T>) {
  const [localSearch, setLocalSearch] = useState('');
  const [sortKey, setSortKey] = useState<string | null>(null);
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [localPage, setLocalPage] = useState(1);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const activePage = page ?? localPage;
  const isServerPaginated = typeof onPageChange === 'function';

  const filteredData = useMemo(() => {
    if (!searchable || !localSearch.trim()) return data;
    const q = localSearch.toLowerCase();
    if (searchFilter) {
      return data.filter((row) => searchFilter(row, q));
    }
    return data.filter((row) =>
      JSON.stringify(row).toLowerCase().includes(q)
    );
  }, [data, searchable, localSearch, searchFilter]);

  const sortedData = useMemo(() => {
    if (!sortKey) return filteredData;
    const col = columns.find((c) => c.key === sortKey);
    if (!col) return filteredData;

    return [...filteredData].sort((a, b) => {
      const valA = col.sortValue
        ? col.sortValue(a)
        : String((a as unknown as Record<string, unknown>)[col.key] ?? '');
      const valB = col.sortValue
        ? col.sortValue(b)
        : String((b as unknown as Record<string, unknown>)[col.key] ?? '');

      if (typeof valA === 'number' && typeof valB === 'number') {
        return sortDir === 'asc' ? valA - valB : valB - valA;
      }
      return sortDir === 'asc'
        ? String(valA).localeCompare(String(valB))
        : String(valB).localeCompare(String(valA));
    });
  }, [filteredData, sortKey, sortDir, columns]);

  const totalCount = totalItems ?? sortedData.length;
  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));

  const visibleRows = useMemo(() => {
    if (isServerPaginated) return sortedData;
    const start = (activePage - 1) * pageSize;
    return sortedData.slice(start, start + pageSize);
  }, [sortedData, isServerPaginated, activePage, pageSize]);

  const handleSort = (key: string) => {
    if (sortKey === key) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir('asc');
    }
  };

  const handlePageSelect = (nextPage: number) => {
    const bounded = Math.max(1, Math.min(totalPages, nextPage));
    if (onPageChange) {
      onPageChange(bounded);
    } else {
      setLocalPage(bounded);
    }
  };

  const toggleExpand = (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const allVisibleSelected =
    visibleRows.length > 0 &&
    visibleRows.every((row) => selectedKeys.includes(keyExtractor(row)));

  const toggleSelectAll = () => {
    if (!onSelectionChange) return;
    if (allVisibleSelected) {
      const visibleSet = new Set(visibleRows.map(keyExtractor));
      onSelectionChange(selectedKeys.filter((k) => !visibleSet.has(k)));
    } else {
      const merged = new Set([
        ...selectedKeys,
        ...visibleRows.map(keyExtractor),
      ]);
      onSelectionChange(Array.from(merged));
    }
  };

  const toggleSelectOne = (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    if (!onSelectionChange) return;
    if (selectedKeys.includes(id)) {
      onSelectionChange(selectedKeys.filter((k) => k !== id));
    } else {
      onSelectionChange([...selectedKeys, id]);
    }
  };

  return (
    <div className="cyber-card overflow-hidden">
      {searchable && (
        <div className="p-4 border-b border-gray-800/80 flex items-center justify-between gap-3">
          <div className="relative max-w-sm w-full">
            <Search className="w-4 h-4 text-gray-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={localSearch}
              onChange={(e) => {
                setLocalSearch(e.target.value);
                setLocalPage(1);
              }}
              placeholder={searchPlaceholder}
              className="cyber-input pl-9 py-2"
            />
          </div>
          <span className="text-xs text-gray-500 font-mono">
            {totalCount} total
          </span>
        </div>
      )}

      {isLoading ? (
        <div className="py-16">
          <LoadingSpinner label="Querying telemetry..." />
        </div>
      ) : visibleRows.length === 0 ? (
        <div className="py-16 px-6 text-center">
          <p className="text-base font-medium text-gray-200">{emptyTitle}</p>
          <p className="text-sm text-gray-500 mt-1 max-w-md mx-auto">
            {emptyDescription}
          </p>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-gray-800 bg-gray-950/60">
                {selectable && (
                  <th className="w-10 px-4 py-3">
                    <input
                      type="checkbox"
                      checked={allVisibleSelected}
                      onChange={toggleSelectAll}
                      className="rounded border-gray-700 bg-gray-900 text-emerald-500 focus:ring-emerald-500"
                      aria-label="Select all rows"
                    />
                  </th>
                )}
                {renderExpandedRow && <th className="w-10 px-3 py-3" />}
                {columns.map((col) => (
                  <th
                    key={col.key}
                    className={`px-4 py-3 text-xs font-semibold uppercase tracking-wider text-gray-400 ${
                      col.sortable ? 'cursor-pointer select-none hover:text-gray-200' : ''
                    } ${col.className || ''}`}
                    onClick={col.sortable ? () => handleSort(col.key) : undefined}
                  >
                    <div className="inline-flex items-center gap-1.5">
                      <span>{col.header}</span>
                      {col.sortable && (
                        <span className="text-gray-500">
                          {sortKey === col.key ? (
                            sortDir === 'asc' ? (
                              <ArrowUp className="w-3.5 h-3.5 text-emerald-400" />
                            ) : (
                              <ArrowDown className="w-3.5 h-3.5 text-emerald-400" />
                            )
                          ) : (
                            <ArrowUpDown className="w-3.5 h-3.5" />
                          )}
                        </span>
                      )}
                    </div>
                  </th>
                ))}
              </tr>
            </thead>

            <tbody className="divide-y divide-gray-800/70">
              {visibleRows.map((row) => {
                const rowId = keyExtractor(row);
                const isExpanded = Boolean(expandedIds[rowId]);
                const isSelected = selectedKeys.includes(rowId);

                return (
                  <React.Fragment key={rowId}>
                    <tr
                      onClick={onRowClick ? () => onRowClick(row) : undefined}
                      className={`transition-colors ${
                        onRowClick ? 'cursor-pointer hover:bg-gray-800/50' : 'hover:bg-gray-800/30'
                      } ${isSelected ? 'bg-emerald-500/5' : ''}`}
                    >
                      {selectable && (
                        <td
                          className="px-4 py-3.5"
                          onClick={(e) => toggleSelectOne(rowId, e)}
                        >
                          <input
                            type="checkbox"
                            checked={isSelected}
                            onChange={() => {}}
                            className="rounded border-gray-700 bg-gray-900 text-emerald-500 focus:ring-emerald-500"
                            aria-label={`Select row ${rowId}`}
                          />
                        </td>
                      )}
                      {renderExpandedRow && (
                        <td className="px-3 py-3.5">
                          <button
                            onClick={(e) => toggleExpand(rowId, e)}
                            className="p-1 rounded hover:bg-gray-700/60 text-gray-400 hover:text-white transition-colors"
                            aria-label="Toggle raw event details"
                          >
                            {isExpanded ? (
                              <ChevronDown className="w-4 h-4 text-emerald-400" />
                            ) : (
                              <ChevronRight className="w-4 h-4" />
                            )}
                          </button>
                        </td>
                      )}
                      {columns.map((col) => (
                        <td
                          key={col.key}
                          className={`px-4 py-3.5 text-sm text-gray-200 ${col.className || ''}`}
                        >
                          {col.render(row)}
                        </td>
                      ))}
                    </tr>

                    {renderExpandedRow && isExpanded && (
                      <tr className="bg-gray-950/90">
                        <td
                          colSpan={
                            columns.length +
                            (selectable ? 1 : 0) +
                            (renderExpandedRow ? 1 : 0)
                          }
                          className="px-6 py-4 border-t border-gray-800/80"
                        >
                          {renderExpandedRow(row)}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Pagination Footer */}
      {!isLoading && totalCount > 0 && (
        <div className="px-4 py-3 border-t border-gray-800/80 flex flex-wrap items-center justify-between gap-3 bg-gray-950/40">
          <span className="text-xs text-gray-400 font-mono">
            Page {activePage} of {totalPages} ({totalCount} items)
          </span>
          <div className="flex items-center gap-1.5">
            <button
              onClick={() => handlePageSelect(activePage - 1)}
              disabled={activePage <= 1}
              className="p-1.5 rounded-lg border border-gray-800 text-gray-400 hover:text-white hover:bg-gray-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              aria-label="Previous page"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              onClick={() => handlePageSelect(activePage + 1)}
              disabled={activePage >= totalPages}
              className="p-1.5 rounded-lg border border-gray-800 text-gray-400 hover:text-white hover:bg-gray-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              aria-label="Next page"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export default DataTable;
