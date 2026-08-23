import { NextResponse } from "next/server";
import { rateLimit, getClientIp, escapeHtml, escapeSubject, isPlausibleEmail } from "@/lib/mail-guard";
import { Resend } from "resend";

const resendApiKey = process.env.RESEND_API_KEY;
const resend = resendApiKey ? new Resend(resendApiKey) : null;

export async function POST(req) {
  // ⚠ VOLUME BOUND (audit F-0056) — fixed-window, per-isolate, per-IP. Bounds one noisy
  // sender; does nothing against a distributed one. The recipient authority is removed at
  // the autoresponder below, not here.
  const ip = getClientIp(req.headers);
  const ipGate = rateLimit(`contact:ip:${ip}`, 5, 60_000);
  if (!ipGate.allowed) {
    return NextResponse.json(
      { ok: false, message: "Too many requests. Please try again shortly." },
      { status: 429, headers: { "Retry-After": String(Math.ceil((ipGate.resetAt - Date.now()) / 1000)) } }
    );
  }
  try {
    const body = await req.json();

    const name = body?.name?.trim() || "";
    const email = body?.email?.trim() || "";
    const phone = body?.phone?.trim() || "";
    const role = body?.role?.trim() || "";
    const facilityType = body?.facilityType?.trim() || "";
    const state = body?.state?.trim() || "";
    const urgency = body?.urgency?.trim() || "";
    const details = body?.details?.trim() || "";
    const sendChecklist = Boolean(body?.sendChecklist);

    if (!name || !email || !phone || !role || !facilityType || !state || !urgency) {
      return NextResponse.json(
        { ok: false, message: "Please complete the required fields." },
        { status: 400 }
      );
    }

    if (!resend) {
      return NextResponse.json(
        {
          ok: false,
          message:
            "Email service not configured. Please add RESEND_API_KEY and try again.",
        },
        { status: 500 }
      );
    }

    const fromAddress =
      process.env.LEAD_FROM_EMAIL || "mark@mail.callordut.com";
    const toAddress =
      process.env.LEAD_TO_EMAIL || "mark@mail.callordut.com";

    // ⛔⛔ THE CALLER-SUPPLIED ADDRESS IS GONE FROM THIS SET (audit F-0069).
    // This was `new Set([toAddress, "mark@mail.callordut.com", email])` — the internal lead
    // notification, carrying raw caller-supplied HTML, was delivered to whatever address the
    // anonymous submitter typed, BEFORE the isPlausibleEmail gate fifty lines below. That is the
    // arbitrary-recipient primitive F-0056 was filed for, still open after the remediation that
    // claimed to have closed it: attacker content, attacker recipient, our sending domain.
    // ⚠ It also echoed every internal field back to the submitter, including the Source label.
    const recipientSet = new Set([toAddress, "mark@mail.callordut.com"].filter(Boolean));
    const primaryRecipients = Array.from(recipientSet);

    // ⚠ ESCAPED 2026-08-22, audit F-0066. Caller-supplied, previously raw.
    const html = `
      <h2>New Cannabis Security Lead</h2>
      <p><strong>Name:</strong> ${escapeHtml(name)}</p>
      <p><strong>Email:</strong> ${escapeHtml(email)}</p>
      <p><strong>Phone:</strong> ${escapeHtml(phone)}</p>
      <p><strong>Role:</strong> ${escapeHtml(role)}</p>
      <p><strong>Facility Type:</strong> ${escapeHtml(facilityType)}</p>
      <p><strong>State:</strong> ${escapeHtml(state)}</p>
      <p><strong>Urgency:</strong> ${escapeHtml(urgency)}</p>
      <p><strong>Project Details:</strong><br/>${escapeHtml(details || "Not provided", 2000).replace(/\n/g, "<br/>")}</p>
      <p><strong>Checklist Requested:</strong> ${sendChecklist ? "Yes" : "No"}</p>
      <p><strong>Source:</strong> Cannabis Security Landing (security.callordut.com)</p>
    `;

    const { data, error } = await resend.emails.send({
      from: fromAddress,
      to: primaryRecipients,
      // reply_to validated before use; an unusable value drops the header, never the lead.
      ...(isPlausibleEmail(email) ? { reply_to: email } : {}),
      subject: escapeSubject(`New Cannabis Security Lead — ${name}`),
      html,
    });

    if (error || !data?.id) {
      console.error("Resend error:", error);
      return NextResponse.json(
        {
          ok: false,
          message:
            "We couldn't send your request right now. Please try again in a moment.",
        },
        { status: 502 }
      );
    }

    // ⚠ BEHAVIOUR PRESERVED DELIBERATELY (F-0069). Removing `email` from the notification
    // recipients above would otherwise have left a submitter who did NOT tick the checklist box
    // with no acknowledgement at all — the raw internal mail was doubling as their receipt. So
    // this block now runs for EVERY submitter and the checklist link is what stays conditional.
    // The body is escaped and the recipient is validated and per-recipient windowed, which the
    // send it replaces was neither. This mirrors conference-room-design's contact route, which
    // already sends every prospect an escaped confirmation — it is not a new product behaviour.
    if (email) {
      const checklistUrl =
        process.env.CHECKLIST_URL ||
        "https://security.callordut.com/Cannabis%20Facility%20Security%20Readiness%20Checklist.pdf";
      try {
        // Autoresponder: the ONLY caller-named recipient here (audit F-0056).
        if (!isPlausibleEmail(email)) {
          return NextResponse.json({ ok: true }, { status: 200 });
        }
        if (!rateLimit(`contact:to:${String(email).toLowerCase()}`, 3, 3_600_000).allowed) {
          return NextResponse.json({ ok: true }, { status: 200 });
        }
        await resend.emails.send({
          from: fromAddress,
          to: email,
          subject: sendChecklist
            ? "Your Cannabis Security Checklist"
            : "We received your request — CalLord Unified Technologies",
          html: `
            <p>Hi ${escapeHtml(name.split(" ")[0] || "there", 60)},</p>
            ${sendChecklist
              ? `<p>Here is your Cannabis Security Readiness Checklist:</p>
            <p><a href="${checklistUrl}">${checklistUrl}</a></p>`
              : `<p>Thanks for reaching out — we received your request and will reply shortly.</p>`}
            <p>If you’d like us to review your facility for compliance, reply here or book a free assessment on our site.</p>
            <p>— CalLord Unified Technologies</p>
          `,
        });
      } catch (err) {
        console.error("Checklist send error:", err);
      }
    }

    return NextResponse.json({ ok: true }, { status: 200 });
  } catch (err) {
    console.error("Email send failed:", err);
    return NextResponse.json(
      { ok: false, message: "Server error. Please try again shortly." },
      { status: 500 }
    );
  }
}
