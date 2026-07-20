import { OnTransactionHandler, OnRpcRequestHandler } from '@metamask/snaps-sdk';
import { panel, text, heading, divider, copyable } from '@metamask/snaps-sdk';

const CALYX_API = 'http://127.0.0.1:8000';
const TIMEOUT_MS = 5000;

async function fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(id);
  }
}

export const onTransaction: OnTransactionHandler = async ({ transaction, transactionOrigin }) => {
  const toAddress = transaction.to;
  if (!toAddress) return { content: panel([text('No contract target — native transfer.')]) };

  const calldata = (transaction.data as string) || '0x';
  const hasCalldata = calldata.length > 2;

  try {
    // Run calldata verification and contract analysis in parallel
    const [calldataResult, contractResult] = await Promise.allSettled([
      hasCalldata
        ? fetchWithTimeout(`${CALYX_API}/verify-calldata`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ calldata }),
          }).then((r) => r.json())
        : Promise.resolve(null),

      fetchWithTimeout(`${CALYX_API}/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ address: toAddress, network: 'ethereum' }),
      }).then((r) => r.json()),
    ]);

    const calldata_data =
      calldataResult.status === 'fulfilled' ? calldataResult.value : null;
    const contract_data =
      contractResult.status === 'fulfilled' ? contractResult.value : null;

    const calldataMismatch = calldata_data?.calldata_mismatch === true;
    const riskLevel = contract_data?.risk_level || 'UNKNOWN';
    const riskScore = contract_data?.risk_score || 0;
    const exploitProb = contract_data?.exploit_probability || 0;
    const amTypes = contract_data?.am_types_found || [];
    const plainFindings: string[] = [
      ...(calldata_data?.findings_plain || []),
      ...(contract_data?.findings_plain || []),
    ];

    // === CRITICAL: calldata mismatch or HIGH/CRITICAL contract risk ===
    if (calldataMismatch || riskLevel === 'CRITICAL' || riskLevel === 'HIGH') {
      const items = [
        heading('🚨 Calyx: Do Not Sign'),
        divider(),
      ];

      if (calldataMismatch) {
        items.push(text('**UI Manipulation Detected** — what this transaction shows you does not match what it will actually do. This is the same attack class behind the $1.5B Bybit hack.'));
        divider();
      }

      if (riskLevel === 'CRITICAL' || riskLevel === 'HIGH') {
        items.push(text(`**Contract Risk:** ${riskLevel} (exploit probability ${(exploitProb * 100).toFixed(0)}%)`));
        if (amTypes.length > 0) {
          items.push(text(`**Vulnerability patterns:** ${amTypes.join(', ')}`));
        }
      }

      if (plainFindings.length > 0) {
        items.push(divider());
        items.push(text('**Findings:**'));
        plainFindings.slice(0, 3).forEach((f) => items.push(text(`• ${f}`)));
      }

      if (transactionOrigin) {
        items.push(divider());
        items.push(text(`Origin: ${transactionOrigin}`));
      }

      items.push(divider());
      items.push(text('**Recommendation:** Reject this transaction and do not interact with this contract.'));
      items.push(copyable(toAddress));

      return { content: panel(items) };
    }

    // === MEDIUM risk ===
    if (riskLevel === 'MEDIUM') {
      return {
        content: panel([
          heading('⚠️ Calyx: Proceed With Awareness'),
          divider(),
          text(`**Risk Level:** ${riskLevel} — some patterns detected, likely low severity.`),
          text(`Risk score: ${(riskScore * 100).toFixed(1)}%`),
          amTypes.length > 0
            ? text(`Patterns: ${amTypes.join(', ')}`)
            : text('No high-severity patterns found.'),
          divider(),
          text('Verify this contract is trusted before signing.'),
        ]),
      };
    }

    // === LOW / CLEAN ===
    return {
      content: panel([
        heading('✅ Calyx: Looks Safe'),
        divider(),
        text(`Risk score: ${(riskScore * 100).toFixed(1)}% — no exploit patterns detected.`),
        text('No UI manipulation detected in calldata.'),
      ]),
    };
  } catch (error) {
    return {
      content: panel([
        heading('⚠️ Calyx Offline'),
        text('Could not reach the Calyx API. Start the server with:'),
        copyable('uvicorn api.server:app --reload'),
      ]),
    };
  }
};

export const onRpcRequest: OnRpcRequestHandler = async ({ origin, request }) => {
  switch (request.method) {
    case 'hello':
      return snap.request({
        method: 'snap_dialog',
        params: {
          type: 'alert',
          content: panel([
            heading('Calyx Snap Active'),
            text(`Connected to: **${origin}**`),
            text('Transaction calldata verification is standing by.'),
            text('Calyx detects UI manipulation attacks and bytecode vulnerabilities before you sign.'),
          ]),
        },
      });
    default:
      throw new Error('Method not found.');
  }
};
