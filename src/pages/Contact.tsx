import React, { useState } from 'react';
import { CheckCircle2, Mail, MapPin, PhoneCall, Send } from 'lucide-react';
import { Navbar } from '../components/Navbar';
import { api, extractErrorMessage } from '../services/api';
import { useToast } from '../context/ToastContext';

export function Contact() {
  const { showToast } = useToast();
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [subject, setSubject] = useState('');
  const [message, setMessage] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [recordedNotice, setRecordedNotice] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (fullName.trim().length < 2) {
      showToast('error', 'Validation Error', 'Full name must be at least 2 characters.');
      return;
    }
    if (message.trim().length < 10) {
      showToast('error', 'Validation Error', 'Message must be at least 10 characters.');
      return;
    }

    setSubmitting(true);
    setRecordedNotice(null);
    try {
      const res = await api.post<{ status: string; inquiry_id: string; message: string }>(
        '/contact',
        {
          full_name: fullName.trim(),
          email: email.trim(),
          subject: subject.trim(),
          message: message.trim(),
        }
      );
      setRecordedNotice(res.data.message);
      showToast(
        'success',
        'Inquiry Recorded',
        `Reference #${res.data.inquiry_id} saved to SOC database.`
      );
      setFullName('');
      setEmail('');
      setSubject('');
      setMessage('');
    } catch (err) {
      showToast('error', 'Submission Failed', extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#F8FAFC] dark:bg-[#0B1120]">
      <Navbar />
      <main className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-12 w-full">
        <div className="grid grid-cols-1 lg:grid-cols-5 gap-8">
          {/* SOC Channels */}
          <div className="lg:col-span-2 space-y-6">
            <div>
              <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
                SOC Communications
              </p>
              <h1 className="text-3xl font-extrabold text-slate-900 dark:text-white mt-1">
                Contact Security Warden
              </h1>
              <p className="text-sm text-slate-600 dark:text-slate-300 mt-2 leading-relaxed">
                Reach out to our Security Operations Center for gateway deployment inquiries,
                incident escalations, or compliance questions.
              </p>
            </div>

            <div className="space-y-4">
              <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-4 flex items-start gap-3.5">
                <Mail className="w-5 h-5 text-cyan-500 shrink-0 mt-0.5" />
                <div>
                  <p className="text-xs font-semibold uppercase text-slate-400">SOC Email</p>
                  <p className="text-sm font-bold text-slate-900 dark:text-white">
                    soc-support@securitywarden.io
                  </p>
                </div>
              </div>

              <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-4 flex items-start gap-3.5">
                <PhoneCall className="w-5 h-5 text-emerald-500 shrink-0 mt-0.5" />
                <div>
                  <p className="text-xs font-semibold uppercase text-slate-400">
                    Incident Hotline
                  </p>
                  <p className="text-sm font-bold text-slate-900 dark:text-white">
                    24/7 Incident Hotline
                  </p>
                  <p className="text-xs text-slate-500">Priority triage for active containment</p>
                </div>
              </div>

              <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-4 flex items-start gap-3.5">
                <MapPin className="w-5 h-5 text-amber-500 shrink-0 mt-0.5" />
                <div>
                  <p className="text-xs font-semibold uppercase text-slate-400">Location</p>
                  <p className="text-sm font-bold text-slate-900 dark:text-white">
                    SOC Operations Center
                  </p>
                </div>
              </div>
            </div>
          </div>

          {/* Form */}
          <div className="lg:col-span-3 rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-6 sm:p-8 shadow-sm">
            <h2 className="text-lg font-bold text-slate-900 dark:text-white mb-5">
              Submit a SOC Inquiry
            </h2>

            {recordedNotice && (
              <div className="mb-5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 flex items-start gap-3 text-xs text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="w-5 h-5 text-emerald-500 shrink-0" />
                <span>{recordedNotice}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold mb-1.5">Full Name</label>
                  <input
                    type="text"
                    required
                    minLength={2}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Jordan Vance"
                    className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-sm focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold mb-1.5">Email</label>
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="jordan@organization.io"
                    className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-sm focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold mb-1.5">Subject</label>
                <input
                  type="text"
                  required
                  minLength={3}
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  placeholder="In-Line Gateway Integration Inquiry"
                  className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-sm focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold mb-1.5">Message</label>
                <textarea
                  required
                  minLength={10}
                  rows={5}
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  placeholder="Describe your security workflow or question..."
                  className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-sm focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center justify-center gap-2 px-6 py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-sm disabled:opacity-50 transition-colors"
              >
                <Send className="w-4 h-4" />
                <span>{submitting ? 'Recording...' : 'Send Message'}</span>
              </button>
            </form>
          </div>
        </div>
      </main>
    </div>
  );
}
