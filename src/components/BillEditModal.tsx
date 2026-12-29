import React, { useEffect, useMemo, useState } from 'react';
import { X, Plus, Trash2, Loader2, Pencil, AlertTriangle } from 'lucide-react';
import { Order, Product } from '../types';
import { OrderService, ProductService } from '../services/api';
import { useCurrency } from '../context/CurrencyContext';

interface BillEditModalProps {
  order: Order;
  onClose: () => void;
  onSaved: (order: Order) => void;
}

interface EditLine {
  key: string;
  productId: string;
  quantity: string;
  freeQuantity: string;
  unitPrice: string;
  discountAmount: string;
}

const num = (v: string) => {
  const n = parseFloat(v);
  return isFinite(n) && n > 0 ? n : 0;
};
const whole = (v: string) => {
  const n = parseInt(v, 10);
  return isFinite(n) && n > 0 ? n : 0;
};
const round2 = (n: number) => Math.round(n * 100) / 100;
let keySeq = 0;
const newKey = () => `l${++keySeq}`;

/**
 * Admin: change a saved bill. Only the sold lines, bill discount, cash paid when billing and
 * the paper bill number can change. Customer returns and bottles stay as they were.
 * The server moves only the difference in stock and in the customer's balance.
 */
export const BillEditModal: React.FC<BillEditModalProps> = ({ order, onClose, onSaved }) => {
  const { formatMoney } = useCurrency();
  const [products, setProducts] = useState<Product[]>([]);
  const [lines, setLines] = useState<EditLine[]>(() =>
    (order.items || []).map(i => ({
      key: newKey(),
      productId: i.productId,
      quantity: String(i.quantity || 0),
      freeQuantity: String(i.freeQuantity || 0),
      unitPrice: String(i.unitPrice ?? 0),
      discountAmount: String(i.discountAmount || 0)
    }))
  );

  const oldItemDiscounts = (order.items || []).reduce((a, i) => a + (i.discountAmount || 0), 0);
  const [billDiscount, setBillDiscount] = useState<string>(String(round2(Math.max(0, (order.discountAmount || 0) - oldItemDiscounts))));

  // What receipts have already paid stays paid; the rest is the cash taken when billing
  const receiptsPaid = round2(
    (order.allocations || [])
      .filter(a => (a.payment as any)?.chequeStatus !== 'BOUNCED')
      .reduce((a, x) => a + (x.amount || 0), 0)
  );
  const receiptNumbers = Array.from(new Set((order.allocations || []).map(a => a.payment?.receiptNumber).filter(Boolean)));
  const isCheque = order.paymentMethod === 'CHEQUE';
  const [cashPaid, setCashPaid] = useState<string>(String(round2(Math.max(0, (order.paidAmount || 0) - receiptsPaid))));
  const [paperBill, setPaperBill] = useState<string>(order.paperBillNumber || '');
  const [reason, setReason] = useState<string>('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    ProductService.getAll()
      .then(list => setProducts(list.filter((p: any) => !p.isRawMaterial)))
      .catch(() => setProducts([]));
  }, []);

  const productName = (id: string) =>
    products.find(p => p.id === id)?.name || (order.items || []).find(i => i.productId === id)?.product?.name || 'Select a product';

  const setLine = (key: string, patch: Partial<EditLine>) =>
    setLines(ls => ls.map(l => (l.key === key ? { ...l, ...patch } : l)));

  const pickProduct = (key: string, productId: string) => {
    const p = products.find(x => x.id === productId);
    setLine(key, { productId, unitPrice: p ? String(p.unitPrice) : '0' });
  };

  // The same sums the server does, so the admin sees the new total before saving
  const totals = useMemo(() => {
    let subtotal = 0;
    let itemDisc = 0;
    for (const l of lines) {
      const qty = whole(l.quantity);
      const gross = round2(num(l.unitPrice) * qty);
      subtotal += gross;
      itemDisc += Math.min(gross, num(l.discountAmount));
    }
    subtotal = round2(subtotal);
    itemDisc = round2(itemDisc);
    const afterItem = Math.max(0, subtotal - itemDisc);
    const billDisc = round2(Math.min(afterItem, num(billDiscount)));
    const returns = order.returnAmount || 0;
    const netBeforeCredit = round2(Math.max(0, subtotal - itemDisc - billDisc - returns));
    const netTotal = round2(Math.max(0, netBeforeCredit - (order.appliedCreditAmount || 0)) + (order.bottleChargeAmount || 0));
    const cash = isCheque ? Math.max(0, (order.paidAmount || 0) - receiptsPaid) : Math.min(num(cashPaid), Math.max(0, netTotal - receiptsPaid));
    const paid = round2(receiptsPaid + cash);
    const balance = Math.max(0, round2(netTotal - paid));
    return { subtotal, itemDisc, billDisc, returns, netTotal, paid, balance };
  }, [lines, billDiscount, cashPaid, order, receiptsPaid, isCheque]);

  const usedProductIds = new Set(lines.map(l => l.productId).filter(Boolean));
  const hasEmptyProduct = lines.some(l => !l.productId);
  const hasNoItems = lines.every(l => whole(l.quantity) + whole(l.freeQuantity) === 0);
  const belowReceipts = totals.netTotal + 0.005 < receiptsPaid;

  const handleSave = async () => {
    setError(null);
    if (hasEmptyProduct) return setError('Choose a product on every line, or remove the empty line.');
    if (hasNoItems) return setError('A bill needs at least one item. To remove the whole bill, use Delete bill.');
    setSaving(true);
    try {
      const saved = await OrderService.update(order.id, {
        items: lines
          .filter(l => whole(l.quantity) + whole(l.freeQuantity) > 0)
          .map(l => ({
            productId: l.productId,
            quantity: whole(l.quantity),
            freeQuantity: whole(l.freeQuantity),
            unitPrice: num(l.unitPrice),
            discountAmount: num(l.discountAmount)
          })),
        billDiscountAmount: num(billDiscount),
        cashPaid: isCheque ? undefined : num(cashPaid),
        paperBillNumber: paperBill,
        reason: reason.trim() || undefined
      });
      onSaved(saved);
    } catch (err: any) {
      setError(err?.response?.data?.error || err?.message || 'Could not save the changes.');
    } finally {
      setSaving(false);
    }
  };

  const input = 'w-full bg-white border border-slate-300 rounded-lg px-2 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-blue-400';

  return (
    <div className="fixed inset-0 z-[70] bg-slate-900/60 backdrop-blur-xs flex items-center justify-center p-2 sm:p-4 print:hidden">
      <div className="bg-white rounded-2xl w-full max-w-3xl max-h-[94vh] flex flex-col shadow-2xl border border-slate-200 overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Pencil className="w-4 h-4 text-blue-600" /> Edit bill {order.orderNumber}
            </h3>
            <p className="text-[11px] text-slate-500">
              {order.customer?.name || 'Walk-in customer'} · {order.lorry ? `Lorry ${order.lorry.vehicleNumber}` : 'Warehouse counter'}
            </p>
          </div>
          <button type="button" onClick={onClose} className="p-1.5 text-slate-400 hover:text-slate-600 rounded-xl hover:bg-slate-100 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="overflow-y-auto p-4 space-y-4">
          <div className="text-[11px] text-slate-600 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2">
            Only the change is applied: extra goods are taken from {order.lorry ? 'the lorry (or the warehouse if its day is settled)' : 'the warehouse'},
            goods taken off the bill go back, and the customer's balance moves by the difference.
            {(order.returnAmount || 0) > 0 || (order.bottleChargeAmount || 0) > 0
              ? ' Customer returns and bottle charges on this bill stay as they are.'
              : ''}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs min-w-[640px]">
              <thead>
                <tr className="text-[10px] uppercase tracking-wider text-slate-500 border-b border-slate-200">
                  <th className="text-left py-2 pr-2">Product</th>
                  <th className="text-right py-2 px-1 w-20">Qty</th>
                  <th className="text-right py-2 px-1 w-20">Free</th>
                  <th className="text-right py-2 px-1 w-24">Unit price</th>
                  <th className="text-right py-2 px-1 w-24">Line discount</th>
                  <th className="text-right py-2 px-1 w-24">Line total</th>
                  <th className="w-8" />
                </tr>
              </thead>
              <tbody>
                {lines.map(l => {
                  const gross = round2(num(l.unitPrice) * whole(l.quantity));
                  const lineTotal = round2(gross - Math.min(gross, num(l.discountAmount)));
                  return (
                    <tr key={l.key} className="border-b border-slate-100">
                      <td className="py-1.5 pr-2">
                        <select
                          value={l.productId}
                          onChange={e => pickProduct(l.key, e.target.value)}
                          className={input}
                          aria-label="Product"
                        >
                          {!l.productId && <option value="">Select a product</option>}
                          {l.productId && !products.some(p => p.id === l.productId) && (
                            <option value={l.productId}>{productName(l.productId)}</option>
                          )}
                          {products
                            .filter(p => p.id === l.productId || !usedProductIds.has(p.id))
                            .map(p => (
                              <option key={p.id} value={p.id}>{p.name}</option>
                            ))}
                        </select>
                      </td>
                      <td className="py-1.5 px-1"><input aria-label="Quantity" type="number" min="0" step="1" inputMode="numeric" value={l.quantity} onChange={e => setLine(l.key, { quantity: e.target.value })} className={`${input} text-right`} /></td>
                      <td className="py-1.5 px-1"><input aria-label="Free quantity" type="number" min="0" step="1" inputMode="numeric" value={l.freeQuantity} onChange={e => setLine(l.key, { freeQuantity: e.target.value })} className={`${input} text-right`} /></td>
                      <td className="py-1.5 px-1"><input aria-label="Unit price" type="number" min="0" step="0.01" inputMode="decimal" value={l.unitPrice} onChange={e => setLine(l.key, { unitPrice: e.target.value })} className={`${input} text-right`} /></td>
                      <td className="py-1.5 px-1"><input aria-label="Line discount" type="number" min="0" step="0.01" inputMode="decimal" value={l.discountAmount} onChange={e => setLine(l.key, { discountAmount: e.target.value })} className={`${input} text-right`} /></td>
                      <td className="py-1.5 px-1 text-right font-mono font-semibold text-slate-800">{formatMoney(lineTotal)}</td>
                      <td className="py-1.5 pl-1 text-right">
                        <button
                          type="button"
                          onClick={() => setLines(ls => ls.filter(x => x.key !== l.key))}
                          className="p-1.5 text-rose-600 hover:bg-rose-50 rounded-lg cursor-pointer"
                          title="Remove this line"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <button
            type="button"
            onClick={() => setLines(ls => [...ls, { key: newKey(), productId: '', quantity: '1', freeQuantity: '0', unitPrice: '0', discountAmount: '0' }])}
            className="text-xs font-bold text-blue-700 hover:bg-blue-50 border border-blue-200 rounded-lg px-3 py-1.5 flex items-center gap-1.5 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> Add item
          </button>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-3">
              <label className="block space-y-1">
                <span className="text-[11px] font-bold text-slate-700">Bill discount (Rs.)</span>
                <input type="number" min="0" step="0.01" inputMode="decimal" value={billDiscount} onChange={e => setBillDiscount(e.target.value)} className={input} />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] font-bold text-slate-700">Cash paid when billing (Rs.)</span>
                <input
                  type="number" min="0" step="0.01" inputMode="decimal"
                  value={cashPaid}
                  onChange={e => setCashPaid(e.target.value)}
                  disabled={isCheque}
                  className={`${input} disabled:bg-slate-100 disabled:text-slate-500`}
                />
                {isCheque && <span className="block text-[10px] text-slate-500">Paid by cheque. The cheque amount does not change here.</span>}
                {receiptsPaid > 0 && (
                  <span className="block text-[10px] text-slate-500">
                    Also paid by receipt {receiptNumbers.join(', ')}: {formatMoney(receiptsPaid)}. That stays as it is.
                  </span>
                )}
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] font-bold text-slate-700">Paper bill number</span>
                <input type="text" value={paperBill} onChange={e => setPaperBill(e.target.value)} className={input} />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] font-bold text-slate-700">Reason (optional)</span>
                <input type="text" value={reason} onChange={e => setReason(e.target.value)} placeholder="e.g. wrong quantity entered" className={input} />
              </label>
            </div>

            <div className="bg-slate-50 border border-slate-200 rounded-xl p-3 text-xs space-y-1.5 self-start">
              <Row label="Subtotal" value={formatMoney(totals.subtotal)} />
              {totals.itemDisc > 0 && <Row label="Line discounts" value={`- ${formatMoney(totals.itemDisc)}`} />}
              {totals.billDisc > 0 && <Row label="Bill discount" value={`- ${formatMoney(totals.billDisc)}`} />}
              {totals.returns > 0 && <Row label="Customer returns" value={`- ${formatMoney(totals.returns)}`} />}
              {(order.appliedCreditAmount || 0) > 0 && <Row label="Return credit used" value={`- ${formatMoney(order.appliedCreditAmount || 0)}`} />}
              {(order.bottleChargeAmount || 0) > 0 && <Row label="Bottle charges" value={formatMoney(order.bottleChargeAmount || 0)} />}
              <div className="border-t border-slate-200 pt-1.5">
                <Row label="New total" value={formatMoney(totals.netTotal)} strong />
                <Row label="Was" value={formatMoney(order.netTotal)} muted />
              </div>
              <Row label="Paid" value={formatMoney(totals.paid)} />
              <Row label="Still to pay" value={formatMoney(totals.balance)} strong />
            </div>
          </div>

          {belowReceipts && (
            <div className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2 flex gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>The new total is less than what receipts have already paid ({formatMoney(receiptsPaid)}). Void the receipt in the customer's payment history first.</span>
            </div>
          )}
          {error && (
            <div className="text-xs font-semibold text-rose-700 bg-rose-50 border border-rose-200 rounded-lg px-3 py-2">{error}</div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 px-4 py-3 border-t border-slate-200">
          <button type="button" onClick={onClose} disabled={saving} className="px-3 py-1.5 rounded-lg text-xs font-bold text-slate-600 hover:bg-slate-100 border border-slate-200 cursor-pointer">
            Cancel
          </button>
          <button
            type="button"
            onClick={handleSave}
            disabled={saving || belowReceipts}
            className="px-4 py-1.5 rounded-lg text-xs font-bold bg-blue-600 hover:bg-blue-700 text-white flex items-center gap-1.5 disabled:opacity-60 cursor-pointer"
          >
            {saving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            Save changes
          </button>
        </div>
      </div>
    </div>
  );
};

const Row: React.FC<{ label: string; value: string; strong?: boolean; muted?: boolean }> = ({ label, value, strong, muted }) => (
  <div className={`flex justify-between gap-3 ${strong ? 'font-bold text-slate-900' : muted ? 'text-slate-400' : 'text-slate-700'}`}>
    <span>{label}</span>
    <span className="font-mono">{value}</span>
  </div>
);
