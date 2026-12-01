"use client";

import { useState } from "react";
import { useForm } from "react-hook-form";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { StepHeading } from "@/components/bank/StepHeading";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api/client";
import { ApiError, applyFieldErrors, unwrap } from "@/lib/api/errors";
import type { components } from "@/lib/api/schema";
import { useOnboardingStatus } from "@/lib/onboarding/status";
import { refreshSession } from "@/lib/session/session";

type DocType = components["schemas"]["DocType"];
type KYCUpload = components["schemas"]["KYCUpload"];

export const MAX_FILE_BYTES = 4 << 20; // the API's limit: 4 MB
const TYPES: Record<string, string> = { "application/pdf": "pdf", "image/jpeg": "jpg", "image/png": "png" };
const EXTENSIONS = /\.(pdf|jpe?g|png)$/i;
const DOC_TYPES: { value: DocType; label: string }[] = [
  { value: "national_id", label: "National ID card" },
  { value: "passport", label: "Passport" },
  { value: "driving_licence", label: "Driving licence" },
];

type Form = { doc_type: DocType | ""; file: FileList | null };

// The type and size checks are for quick feedback only: the API
// checks the file's content (magic bytes, active PDF content) itself.
function checkFile(files: FileList | null): true | string {
  const file = files?.[0];
  if (!file) return "Choose a file to upload.";
  if (!(file.type in TYPES) && !EXTENSIONS.test(file.name)) return "Upload a PDF, JPEG or PNG file.";
  if (file.size > MAX_FILE_BYTES) return "The file is larger than 4 MB.";
  if (file.size === 0) return "That file is empty.";
  return true;
}

export default function KycPage() {
  const status = useOnboardingStatus();
  const [error, setError] = useState<unknown>(null);
  const form = useForm<Form>({ defaultValues: { doc_type: "", file: null } });
  const { errors, isSubmitting } = form.formState;

  const onSubmit = form.handleSubmit(async ({ doc_type, file }) => {
    setError(null);
    const data = new FormData();
    data.append("doc_type", doc_type);
    // The API ignores the file name, so ours stays on this computer.
    data.append("file", file![0], "document");
    try {
      await unwrap(api.POST("/onboarding/kyc", { body: {} as KYCUpload, bodySerializer: () => data }));
      await refreshSession();
    } catch (err) {
      if (applyFieldErrors(err, form.setError)) return;
      if (err instanceof ApiError && err.status === 409) return void refreshSession();
      setError(err);
    }
  });

  const rejected = status.data?.kyc_status === "rejected";
  return (
    <div className="mx-auto grid max-w-md gap-6">
      <StepHeading step={4} title="Upload an identity document">
        A PDF, JPEG or PNG of at most 4 MB. Staff review it before your account opens.
      </StepHeading>

      <p role="note" className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
        This is a demo bank: upload a sample document, never a real ID.
      </p>

      {rejected && (
        <div role="alert" className="grid gap-1 rounded-lg border border-destructive/30 p-3 text-sm">
          <p className="font-medium">Your last document was not accepted.</p>
          {status.data?.reject_reason && <p>Reason: {status.data.reject_reason}</p>}
          <p>Please upload another one.</p>
        </div>
      )}

      <form onSubmit={onSubmit} noValidate className="grid gap-4">
        <div className="grid gap-1.5">
          <Label htmlFor="doc_type">Document type</Label>
          <select
            id="doc_type"
            aria-invalid={errors.doc_type ? true : undefined}
            className="h-8 rounded-lg border border-input bg-transparent px-2 text-sm aria-invalid:border-destructive"
            {...form.register("doc_type", { required: "Choose the document type." })}
          >
            <option value="">Choose…</option>
            {DOC_TYPES.map((d) => (
              <option key={d.value} value={d.value}>
                {d.label}
              </option>
            ))}
          </select>
          {errors.doc_type && <p role="alert" className="text-sm text-destructive">{errors.doc_type.message}</p>}
        </div>

        <div className="grid gap-1.5">
          <Label htmlFor="file">File</Label>
          <input
            id="file"
            type="file"
            accept=".pdf,.jpg,.jpeg,.png,application/pdf,image/jpeg,image/png"
            aria-invalid={errors.file ? true : undefined}
            className="text-sm file:mr-3 file:rounded-md file:border file:bg-transparent file:px-2 file:py-1"
            {...form.register("file", { validate: checkFile })}
          />
          {errors.file && <p role="alert" className="text-sm text-destructive">{errors.file.message}</p>}
        </div>

        {error !== null && <ErrorNotice error={error} />}
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Uploading…" : "Upload"}
        </Button>
      </form>
    </div>
  );
}
