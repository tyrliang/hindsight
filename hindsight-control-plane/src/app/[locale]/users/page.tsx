"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { toast } from "sonner";
import { BankSelector } from "@/components/bank-selector";
import { FeatureNotEnabled } from "@/components/feature-not-enabled";
import { useFeatures } from "@/lib/features-context";
import { useUser, useUserLoading } from "@/lib/user-context";
import { client, type ManagedUser, type UserPermission } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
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
import { Plus, Trash2, Shield, Loader2, Lock } from "lucide-react";

type BankPermissionState = "none" | "read" | "write";

export default function UsersPage() {
  const t = useTranslations("users");
  const tCommon = useTranslations("common");
  const router = useRouter();
  const { features, loading: featuresLoading } = useFeatures();
  const currentUser = useUser();
  const userLoading = useUserLoading();

  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [loading, setLoading] = useState(true);

  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<"admin" | "member">("member");
  const [isCreating, setIsCreating] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<ManagedUser | null>(null);
  const [isDeleting, setIsDeleting] = useState(false);

  const [permissionsUser, setPermissionsUser] = useState<ManagedUser | null>(null);
  const [permissionsMap, setPermissionsMap] = useState<Record<string, BankPermissionState>>({});
  const [allBanks, setAllBanks] = useState<string[]>([]);
  const [isSavingPermissions, setIsSavingPermissions] = useState(false);
  const [permissionsLoading, setPermissionsLoading] = useState(false);

  // Admin-only page. Redirect non-admins away once we know who they are.
  useEffect(() => {
    if (!userLoading && currentUser && currentUser.role !== "admin") {
      router.push("/dashboard");
    }
  }, [currentUser, userLoading, router]);

  const loadUsers = async () => {
    setLoading(true);
    try {
      const response = await client.listUsers();
      setUsers(response.users);
    } catch {
      // Error toast shown by API client interceptor
    } finally {
      setLoading(false);
    }
  };

  // Only call the admin-only endpoint once we've confirmed the caller is an
  // admin under user-auth mode — firing it in legacy access-key mode (where
  // useUser() always returns null) or for a non-admin guarantees a 401/403
  // toast for an endpoint that doesn't apply to this deployment.
  useEffect(() => {
    if (!featuresLoading && features?.user_auth && !userLoading && currentUser?.role === "admin") {
      loadUsers();
    }
  }, [features?.user_auth, featuresLoading, currentUser, userLoading]);

  const handleCreateUser = async () => {
    if (!newEmail || !newPassword) return;
    setIsCreating(true);
    try {
      await client.createUser(newEmail, newPassword, newRole);
      toast.success(t("userCreated"));
      setCreateDialogOpen(false);
      setNewEmail("");
      setNewPassword("");
      setNewRole("member");
      await loadUsers();
    } catch {
      // Error toast shown by API client interceptor
    } finally {
      setIsCreating(false);
    }
  };

  const handleToggleActive = async (user: ManagedUser) => {
    try {
      await client.updateUser(user.id, { is_active: !user.is_active });
      await loadUsers();
    } catch {
      // Error toast shown by API client interceptor
    }
  };

  const handleToggleRole = async (user: ManagedUser) => {
    const newRole = user.role === "admin" ? "member" : "admin";
    try {
      await client.updateUser(user.id, { role: newRole });
      await loadUsers();
    } catch {
      // Error toast shown by API client interceptor
    }
  };

  const handleDeleteUser = async () => {
    if (!deleteTarget) return;
    setIsDeleting(true);
    try {
      await client.deleteUser(deleteTarget.id);
      toast.success(t("userDeleted"));
      setDeleteTarget(null);
      await loadUsers();
    } catch {
      // Error toast shown by API client interceptor
    } finally {
      setIsDeleting(false);
    }
  };

  const openPermissionsEditor = async (user: ManagedUser) => {
    setPermissionsUser(user);
    setPermissionsLoading(true);
    try {
      const [banksResponse, permissionsResponse] = await Promise.all([
        client.listBanks(),
        client.getUserPermissions(user.id),
      ]);
      const bankIds: string[] = banksResponse.banks.map((b: { bank_id: string }) => b.bank_id);
      setAllBanks(bankIds);

      const map: Record<string, BankPermissionState> = {};
      for (const bankId of bankIds) map[bankId] = "none";
      for (const perm of permissionsResponse.permissions) {
        map[perm.bank_id] = perm.permission;
      }
      setPermissionsMap(map);
    } catch {
      // Error toast shown by API client interceptor
      setPermissionsUser(null);
    } finally {
      setPermissionsLoading(false);
    }
  };

  const handleSavePermissions = async () => {
    if (!permissionsUser) return;
    setIsSavingPermissions(true);
    try {
      const permissions: UserPermission[] = Object.entries(permissionsMap)
        .filter(([, state]) => state !== "none")
        .map(([bank_id, state]) => ({ bank_id, permission: state as "read" | "write" }));
      await client.setUserPermissions(permissionsUser.id, permissions);
      toast.success(t("permissionsSaved"));
      setPermissionsUser(null);
    } catch {
      // Error toast shown by API client interceptor
    } finally {
      setIsSavingPermissions(false);
    }
  };

  if (currentUser && currentUser.role !== "admin") {
    return null;
  }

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
        <div className="p-6 max-w-5xl mx-auto space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-2xl font-bold">{t("title")}</h1>
              <p className="text-muted-foreground text-sm">{t("description")}</p>
            </div>
            <Button onClick={() => setCreateDialogOpen(true)}>
              <Plus className="h-4 w-4 mr-2" />
              {t("addUser")}
            </Button>
          </div>

          {loading ? (
            <div className="flex items-center justify-center py-12 text-muted-foreground">
              <Loader2 className="h-5 w-5 animate-spin mr-2" />
              {tCommon("loading")}
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("email")}</TableHead>
                  <TableHead>{t("role")}</TableHead>
                  <TableHead>{t("active")}</TableHead>
                  <TableHead className="text-right">{tCommon("actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((user) => (
                  <TableRow key={user.id}>
                    <TableCell className="font-medium">{user.email}</TableCell>
                    <TableCell>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => handleToggleRole(user)}
                        disabled={user.id === currentUser?.id}
                      >
                        {user.role === "admin" ? t("roleAdmin") : t("roleMember")}
                      </Button>
                    </TableCell>
                    <TableCell>
                      <Switch
                        checked={user.is_active}
                        onCheckedChange={() => handleToggleActive(user)}
                        disabled={user.id === currentUser?.id}
                      />
                    </TableCell>
                    <TableCell className="text-right space-x-1">
                      {user.role !== "admin" && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => openPermissionsEditor(user)}
                          title={t("editPermissions")}
                        >
                          <Shield className="h-4 w-4" />
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setDeleteTarget(user)}
                        disabled={user.id === currentUser?.id}
                        title={tCommon("delete")}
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

      {/* Add User dialog */}
      <Dialog open={createDialogOpen} onOpenChange={setCreateDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("addUserTitle")}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div className="space-y-2">
              <Label htmlFor="new-user-email">{tCommon("email")}</Label>
              <Input
                id="new-user-email"
                type="email"
                placeholder={tCommon("emailPlaceholder")}
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="new-user-password">{tCommon("password")}</Label>
              <Input
                id="new-user-password"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
              />
            </div>
            <div className="space-y-2">
              <Label>{t("role")}</Label>
              <Select value={newRole} onValueChange={(v) => setNewRole(v as "admin" | "member")}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="member">{t("roleMember")}</SelectItem>
                  <SelectItem value="admin">{t("roleAdmin")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setCreateDialogOpen(false)}>
              {tCommon("cancel")}
            </Button>
            <Button onClick={handleCreateUser} disabled={isCreating || !newEmail || !newPassword}>
              {isCreating ? tCommon("saving") : tCommon("create")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Permissions editor dialog */}
      <Dialog
        open={permissionsUser !== null}
        onOpenChange={(open) => !open && setPermissionsUser(null)}
      >
        <DialogContent className="sm:max-w-[500px]">
          <DialogHeader>
            <DialogTitle>
              {t("permissionsFor", { email: permissionsUser?.email ?? "" })}
            </DialogTitle>
          </DialogHeader>
          {permissionsLoading ? (
            <div className="flex items-center justify-center py-8 text-muted-foreground">
              <Loader2 className="h-5 w-5 animate-spin mr-2" />
              {tCommon("loading")}
            </div>
          ) : allBanks.length === 0 ? (
            <p className="text-sm text-muted-foreground py-4">{t("noBanks")}</p>
          ) : (
            <div className="space-y-3 py-2 max-h-[400px] overflow-y-auto">
              {allBanks.map((bankId) => (
                <div key={bankId} className="flex items-center justify-between gap-4">
                  <span className="text-sm font-medium truncate">{bankId}</span>
                  <Select
                    value={permissionsMap[bankId] ?? "none"}
                    onValueChange={(v) =>
                      setPermissionsMap((prev) => ({ ...prev, [bankId]: v as BankPermissionState }))
                    }
                  >
                    <SelectTrigger className="w-[140px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">{t("permissionNone")}</SelectItem>
                      <SelectItem value="read">{t("permissionRead")}</SelectItem>
                      <SelectItem value="write">{t("permissionWrite")}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              ))}
            </div>
          )}
          <DialogFooter>
            <Button variant="ghost" onClick={() => setPermissionsUser(null)}>
              {tCommon("cancel")}
            </Button>
            <Button
              onClick={handleSavePermissions}
              disabled={isSavingPermissions || permissionsLoading}
            >
              {isSavingPermissions ? tCommon("saving") : tCommon("save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Delete confirmation */}
      <AlertDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => !open && setDeleteTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("deleteUserTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("deleteUserConfirm", { email: deleteTarget?.email ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={isDeleting}>{tCommon("cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={handleDeleteUser} disabled={isDeleting}>
              {isDeleting ? tCommon("saving") : tCommon("delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
