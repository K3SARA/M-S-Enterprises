import React, { useEffect, useState } from 'react';
import { AlertTriangle, Check, FileText, Loader2 } from 'lucide-react';
import { Order } from '../types';
import { OrderService } from '../services/api';
import { useCurrency } from '../context/CurrencyContext';
import { isPageVisible } from '../utils/visibility';

type ReviewOrder = Order & { reviewReason?: string };

/**
 * Offline bills the server saved despite a problem (credit stop, not enough stock showing),
 * because the rep had already handed over the goods. An admin checks each one and marks it.
 * Shows nothing when there is nothing to review (or for users who are not admins).
 */
export const NeedsReviewPanel: React.FC<{ onViewInvoice: (order: Order) => void }> = ({ onViewInvoice }) => {
  const { formatMoney } = useCurrency();
  const [orders, setOrders] = useState<ReviewOrder[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = () => {
    OrderService.getNeedsReview()
      .then(list => setOrders(list))
      .catch(() => setOrders([]));
  };

  useEffect(() => {
    load();
    const t = setInterval(() => { if (isPageVisible()) load(); }, 60000);
    return () => clearInterval(t);
  }, []);

  const markChecked = async (id: string) => {
    setBusyId(id);
    try {
      await OrderService.markReviewed(id);
      setOrders(prev => prev.filter(o => o.id !== id));
    } catch {
      // leave it in the list; it can be tried again
    } finally {
      setBusyId(null);
    }
  };

  if (orders.length === 0) return null;

  return (
    <div className="bg-amber-50 border border-amber-200 rounded-2xl p-4 sm:p-5 space-y-3">
      <div className="flex items-start gap-2">
        <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
        <div>
          <h2 className="text-sm font-bold text-amber-900">
            {orders.length} offline bill{orders.length > 1 ? 's' : ''} to check
          </h2>
          <p className="text-xs text-amber-800 mt-0.5">
            These were made on a phone without signal and saved even though something didn't match, because the goods
            had already been handed over. Check each one: enter a missing lorry load, collect the money, or cancel the
            bill if it was wrong. Then mark it checked.
          </p>
        </div>
      </div>

      <div className="divide-y divide-amber-200/70 bg-white rounded-xl border border-amber-200/70">
        {orders.map(o => (
          <div key={o.id} className="p-3 flex flex-col sm:flex-row sm:items-center gap-2 sm:gap-4">
            <div className="flex-1 min-w-0">
              <div className="text-sm font-semibold text-slate-900">
                {o.orderNumber} · {o.customer?.name || 'Customer'}
                {o.lorry?.vehicleNumber ? <span className="text-slate-500 font-normal"> · Lorry {o.lorry.vehicleNumber}</span> : null}
              </div>
              <div className="text-xs text-slate-500">
                {new Date(o.createdAt).toLocaleString()} · {formatMoney(o.netTotal || 0)}
              </div>
              <div className="text-xs text-amber-800 mt-1">{o.reviewReason}</div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => onViewInvoice(o)}
                className="px-3 py-1.5 rounded-lg text-xs font-bold border border-slate-200 text-slate-700 hover:bg-slate-50 flex items-center gap-1.5 cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" />
                Open bill
              </button>
              <button
                type="button"
                onClick={() => markChecked(o.id)}
                disabled={busyId === o.id}
                className="px-3 py-1.5 rounded-lg text-xs font-bold bg-emerald-600 hover:bg-emerald-700 text-white flex items-center gap-1.5 disabled:opacity-60 cursor-pointer"
              >
                {busyId === o.id ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
                Mark checked
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
