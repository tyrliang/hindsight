"use client";

import { useEffect, useState } from "react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";
import { BankSelector } from "@/components/bank-selector";
import { FeatureNotEnabled } from "@/components/feature-not-enabled";
import { useFeatures } from "@/lib/features-context";
import { client, type UserApiKey } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Plus, Trash2, Copy, Check, Loader2, KeyRound, Lock } from "lucide-react";

export default function ApiKeysPage() {
  const t = useTranslations("apiKeys");
  const tCommon = useTranslations("common");
  const { features, loading: featuresLoading } = useFeatures();

  const [keys, setKeys] = useState<UserApiKey[]>([]);
  const [loading, setLoading] = useState(true);

  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [newKeyName, setNewKeyName] = useState("");
  const [isCreating, setIsCreating] = useState(false);
  const [generatedKey, setGeneratedKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [revokeTarget, setRevokeTarget] = useState<UserApiKey | null>(null);
  const [isRevoking, setIsRevoking] = useState(false);

  const loadKeys = async () => {
    setLoading(true);
    try {
      const response = await client.listMyApiKeys();
      setKeys(response.api_keys);
    } catch {
      // Error toast shown by API client interceptor
    } finally {
      setLoading(false);
    }
  };

  // Skip the fetch entirely in legacy access-key mode — the self-service
  // key endpoints only exist behind the UserAuth extension; calling them
  // otherwise guarantees a 404/401 toast for a feature that isn't enabled.
  useEffect(() => {
    if (featuresLoading) return;
    if (features?.user_auth) {
      loadKeys();
    } else {
      setLoading(false);
    }
  }, [features?.user_auth, featuresLoading]);

  const handleCreateKey = async () => {
    if (!newKeyName) return;
    setIsCreating(true);
    try {
      const result = await client.createMyApiKey(newKeyName);
      setGeneratedKey(result.key);
      await loadKeys();
    } catch {
      // Error toast shown by API client interceptor
    } finally {
      setIsCreating(false);
    }
  };

  const handleCopyKey = async () => {
    if (!generatedKey) return;
    await navigator.clipboard.writeText(generatedKey);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const closeCreateDialog = () => {
    setCreateDialogOpen(false);
    setNewKeyName("");
    setGeneratedKey(null);
    setCopied(false);
  };

  const handleRevokeKey = async () => {
    if (!revokeTarget) return;
    setIsRevoking(true);
    try {
      await client.revokeMyApiKey(revokeTarget.id);
      toast.success(t("keyRevoked"));
      setRevokeTarget(null);
      await loadKeys();
    } catch {
      // Error toast shown by API client interceptor
    } finally {
      setIsRevoking(false);
    }
  };

  if (featuresLoading) {
    return null;
  }

  if (!features?.user_auth) {
    return (
      <div className="min-h-screen bg-background flex flex-col">
        <BankSelector />
        <main className="flex-1 overflow-y-auto">
          <FeatureNotEnabled
            icon={Lock}
            title={t("notEnabledTitle")}
            description={t("notEnabledDescription")}
          />
        </main>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-background flex flex-col">
      <BankSelector />

      <main className="flex-1 overflow-y-auto">
        <div className="p-6 max-w-4xl mx-auto space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-2xl font-bold">{t("title")}</h1>
              <p className="text-muted-foreground text-sm">{t("description")}</p>
            </div>
            <Button onClick={() => setCreateDialogOpen(true)}>
              <Plus className="h-4 w-4 mr-2" />
              {t("generateKey")}
            </Button>
          </div>

          {loading ? (
            <div className="flex items-center justify-center py-12 text-muted-foreground">
              <Loader2 className="h-5 w-5 animate-spin mr-2" />
              {tCommon("loading")}
            </div>
          ) : keys.length === 0 ? (
            <div className="text-center py-12 text-muted-foreground">
              <KeyRound className="h-8 w-8 mx-auto mb-2 opacity-50" />
              <p>{t("noKeys")}</p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("name")}</TableHead>
                  <TableHead>{t("keyPrefix")}</TableHead>
                  <TableHead>{t("createdAt")}</TableHead>
                  <TableHead>{t("lastUsedAt")}</TableHead>
                  <TableHead className="text-right">{tCommon("actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {keys.map((key) => (
                  <TableRow key={key.id}>
                    <TableCell className="font-medium">{key.name}</TableCell>
                    <TableCell className="font-mono text-xs">{key.key_prefix}…</TableCell>
                    <TableCell className="text-sm text-muted-foreground">
                      {key.created_at ? new Date(key.created_at).toLocaleString() : "—"}
                    </TableCell>
                    <TableCell className="text-sm text-muted-foreground">
                      {key.last_used_at
                        ? new Date(key.last_used_at).toLocaleString()
                        : t("neverUsed")}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setRevokeTarget(key)}
                        title={t("revoke")}
                      >
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      </main>

      {/* Generate key dialog */}
      <Dialog open={createDialogOpen} onOpenChange={(open) => !open && closeCreateDialog()}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("generateKeyTitle")}</DialogTitle>
          </DialogHeader>

          {generatedKey ? (
            <div className="space-y-4 py-2">
              <p className="text-sm text-amber-600 dark:text-amber-400 font-medium">
                {t("keyShownOnce")}
              </p>
              <div className="flex items-center gap-2">
                <code className="flex-1 p-2 bg-muted rounded text-xs break-all">
                  {generatedKey}
                </code>
                <Button variant="outline" size="icon" onClick={handleCopyKey}>
                  {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
                </Button>
              </div>
            </div>
          ) : (
            <div className="space-y-2 py-2">
              <Label htmlFor="new-key-name">{t("keyName")}</Label>
              <Input
                id="new-key-name"
                placeholder={t("keyNamePlaceholder")}
                value={newKeyName}
                onChange={(e) => setNewKeyName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isCreating && newKeyName) {
                    handleCreateKey();
                  }
                }}
                autoFocus
              />
            </div>
          )}

          <DialogFooter>
            {generatedKey ? (
              <Button onClick={closeCreateDialog}>{tCommon("close")}</Button>
            ) : (
              <>
                <Button variant="ghost" onClick={closeCreateDialog}>
                  {tCommon("cancel")}
                </Button>
                <Button onClick={handleCreateKey} disabled={isCreating || !newKeyName}>
                  {isCreating ? tCommon("saving") : tCommon("create")}
                </Button>
              </>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Revoke confirmation */}
      <AlertDialog
        open={revokeTarget !== null}
        onOpenChange={(open) => !open && setRevokeTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("revokeKeyTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("revokeKeyConfirm", { name: revokeTarget?.name ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={isRevoking}>{tCommon("cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={handleRevokeKey} disabled={isRevoking}>
              {isRevoking ? tCommon("saving") : t("revoke")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
