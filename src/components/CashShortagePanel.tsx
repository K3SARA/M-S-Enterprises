import React, { useEffect, useState } from 'react';
import { Banknote, Check, Loader2 } from 'lucide-react';
import { LorryService } from '../services/api';
import { isPageVisible } from '../utils/visibility';

type ShortSheet = {
  id: string;
  loadingNumber: string;
  date: string;
  settledAt?: string | null;
  lorry?: { vehicleNumber?: string; driverName?: string } | null;
  shortageText: string;
};

/**
 * Day-end settlements where less cash was handed over than the bills and collections say.
 * An admin follows each one up and marks it checked. Shows nothing when there are none.
 */
export const CashShortagePanel: React.FC = () => {
  const [sheets, setSheets] = useState<ShortSheet[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = () => {
    LorryService.getCashShortages()
      .then(list => setSheets(list))
      .catch(() => setSheets([]));
  };

  useEffect(() => {
    load();
    const t = setInterval(() => { if (isPageVisible()) load(); }, 60000);
    return () => clearInterval(t);
  }, []);

  const markChecked = async (id: string) => {
    setBusyId(id);
    try {
      await LorryService.markCashChecked(id);
      setSheets(prev => prev.filter(s => s.id !== id));
    } catch {
      // stays in the list; can be tried again
    } finally {
      setBusyId(null);
    }
  };

  if (sheets.length === 0) return null;

  return (
    <div className="bg-rose-50 border border-rose-200 rounded-2xl p-4 sm:p-5 space-y-3">
      <div className="flex items-start gap-2">
        <Banknote className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
        <div>
          <h2 className="text-sm font-bold text-rose-900">
            {sheets.length} day-end cash shortage{sheets.length > 1 ? 's' : ''}
          </h2>
          <p className="text-xs text-rose-800 mt-0.5">
            Less cash was handed over than the bills and collections of that day add up to. Follow it up with the
            driver or rep, then mark it checked.
          </p>
        </div>
      </div>

      <div className="divide-y divide-rose-200/70 bg-white rounded-xl border border-rose-200/70">
        {sheets.map(s => (
          <div key={s.id} className="p-3 flex flex-col sm:flex-row sm:items-center gap-2 sm:gap-4">
            <div className="flex-1 min-w-0">
              <div className="text-sm font-semibold text-slate-900">
                {s.loadingNumber}
                {s.lorry?.vehicleNumber ? <span className="text-slate-500 font-normal"> · Lorry {s.lorry.vehicleNumber}</span> : null}
                {s.lorry?.driverName ? <span className="text-slate-500 font-normal"> · {s.lorry.driverName}</span> : null}
              </div>
              <div className="text-xs text-slate-500">{new Date(s.settledAt || s.date).toLocaleString()}</div>
              <div className="text-xs text-rose-800 mt-1 font-semibold">Short {s.shortageText}</div>
            </div>
            <button
              type="button"
              onClick={() => markChecked(s.id)}
              disabled={busyId === s.id}
              className="px-3 py-1.5 rounded-lg text-xs font-bold bg-emerald-600 hover:bg-emerald-700 text-white flex items-center gap-1.5 disabled:opacity-60 cursor-pointer shrink-0"
            >
              {busyId === s.id ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
              Mark checked
            </button>
          </div>
        ))}
      </div>
    </div>
  );
};
