<!-- Copyright 2026 OpenObserve Inc.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.
-->

<!--
  Access roles (Cashify fork, OSS build): which streams, services and dashboard folders an
  editor or viewer may see. The server keeps one document per organization
  (GET/PUT /api/{org}/access_roles, admins only) and this page edits it as a whole.
-->
<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { useStore } from "vuex";
import OPageLayout from "@/lib/core/PageLayout/OPageLayout.vue";
import OButton from "@/lib/core/Button/OButton.vue";
import { toast } from "@/lib/feedback/Toast/useToast";
import accessRoles from "@/services/access_roles";
import usersService from "@/services/users";

interface StreamRule {
  type: string;
  name: string;
  servicesText: string;
}
interface FolderRule {
  name: string;
  edit: boolean;
}
interface Role {
  name: string;
  description: string;
  streams: StreamRule[];
  folders: FolderRule[];
}
interface UserRow {
  email: string;
  baseRole: string;
  roles: string[];
}

const STREAM_TYPES = ["logs", "traces", "metrics", "*"];

const store = useStore();
const org = computed(() => store.state.selectedOrganization?.identifier ?? "");

const loading = ref(true);
const saving = ref(false);
const loadError = ref("");
const roles = ref<Role[]>([]);
const users = ref<UserRow[]>([]);
const newUserEmail = ref("");

const splitServices = (text: string) =>
  text
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

async function load() {
  loading.value = true;
  loadError.value = "";
  try {
    const [docRes, usersRes] = await Promise.all([
      accessRoles.get(org.value),
      usersService.orgUsers(org.value).catch(() => ({ data: { data: [] } })),
    ]);
    const doc = docRes.data ?? {};
    roles.value = Object.entries<any>(doc.roles ?? {}).map(([name, role]) => ({
      name,
      description: role.description ?? "",
      streams: (role.streams ?? []).map((s: any) => ({
        type: s.type ?? "*",
        name: s.name ?? "",
        servicesText: (s.services ?? []).join(", "),
      })),
      folders: (role.folders ?? []).map((f: any) => ({ name: f.name ?? "", edit: !!f.edit })),
    }));

    const assigned: Record<string, string[]> = doc.users ?? {};
    const rows = new Map<string, UserRow>();
    for (const u of usersRes.data?.data ?? []) {
      const email = String(u.email ?? "").toLowerCase();
      // Access roles only restrict editors and viewers.
      if (!email || !["editor", "viewer", "user"].includes(u.role)) continue;
      rows.set(email, { email, baseRole: u.role, roles: assigned[email] ?? [] });
    }
    for (const [email, names] of Object.entries(assigned)) {
      if (!rows.has(email)) rows.set(email, { email, baseRole: "", roles: names });
    }
    users.value = [...rows.values()].sort((a, b) => a.email.localeCompare(b.email));
  } catch (e: any) {
    loadError.value =
      e?.response?.status === 403
        ? "Only an admin can manage access roles."
        : e?.response?.data?.message || "Could not load access roles.";
  } finally {
    loading.value = false;
  }
}

function addRole() {
  roles.value.push({
    name: "",
    description: "",
    streams: [{ type: "logs", name: "", servicesText: "" }],
    folders: [],
  });
}

function removeRole(index: number) {
  const [removed] = roles.value.splice(index, 1);
  for (const user of users.value) {
    user.roles = user.roles.filter((r) => r !== removed.name);
  }
}

function renameRole(role: Role, next: string) {
  const previous = role.name;
  role.name = next;
  if (!previous) return;
  for (const user of users.value) {
    user.roles = user.roles.map((r) => (r === previous ? next : r));
  }
}

function toggleUserRole(user: UserRow, roleName: string) {
  user.roles = user.roles.includes(roleName)
    ? user.roles.filter((r) => r !== roleName)
    : [...user.roles, roleName];
}

function addUser() {
  const email = newUserEmail.value.trim().toLowerCase();
  if (!email || !email.includes("@") || users.value.some((u) => u.email === email)) return;
  users.value.push({ email, baseRole: "", roles: [] });
  newUserEmail.value = "";
}

async function save() {
  const names = roles.value.map((r) => r.name.trim());
  if (names.some((n) => !n)) {
    toast({ variant: "error", message: "Every role needs a name.", timeout: 5000 });
    return;
  }
  if (new Set(names).size !== names.length) {
    toast({ variant: "error", message: "Two roles have the same name.", timeout: 5000 });
    return;
  }
  const doc = {
    roles: Object.fromEntries(
      roles.value.map((r) => [
        r.name.trim(),
        {
          description: r.description,
          streams: r.streams
            .filter((s) => s.name.trim())
            .map((s) => ({
              type: s.type,
              name: s.name.trim(),
              services: splitServices(s.servicesText),
            })),
          folders: r.folders
            .filter((f) => f.name.trim())
            .map((f) => ({ name: f.name.trim(), edit: f.edit })),
        },
      ]),
    ),
    users: Object.fromEntries(
      users.value
        .map((u) => [u.email, u.roles.filter((r) => names.includes(r))] as const)
        .filter(([, assigned]) => assigned.length > 0),
    ),
  };
  saving.value = true;
  try {
    await accessRoles.put(org.value, doc);
    toast({ variant: "success", message: "Access roles saved.", timeout: 3000 });
    await load();
  } catch (e: any) {
    toast({
      variant: "error",
      message: e?.response?.data?.message || "Could not save access roles.",
      timeout: 8000,
    });
  } finally {
    saving.value = false;
  }
}

onMounted(load);
</script>

<template>
  <OPageLayout
    data-test="iam-access-roles"
    title="Access roles"
    icon="shield"
    subtitle="Limit editors and viewers to the streams, services and dashboard folders of their own team. Admins always see everything."
    scroll
    pad-y
  >
    <div v-if="loading" class="text-text-secondary p-4">Loading…</div>
    <div v-else-if="loadError" class="text-text-secondary p-4" data-test="access-roles-error">
      {{ loadError }}
    </div>
    <div v-else class="flex flex-col gap-6 pb-10">
      <div class="flex items-center justify-between gap-3">
        <p class="text-text-secondary m-0 max-w-3xl text-sm leading-normal">
          A user with no role here is not restricted. A user with one or more roles sees only what
          those roles allow, and nothing else: no alerts, pipelines or settings.
        </p>
        <OButton data-test="access-roles-save" :loading="saving" @click="save">Save</OButton>
      </div>

      <!-- Roles -->
      <section class="flex flex-col gap-3">
        <div class="flex items-center justify-between">
          <h2 class="text-text-heading m-0 text-base font-semibold">Roles</h2>
          <OButton variant="outline" size="sm" data-test="access-roles-add" @click="addRole">
            Add role
          </OButton>
        </div>
        <p v-if="roles.length === 0" class="text-text-secondary m-0 text-sm">
          No roles yet. Add one, then give it to users below.
        </p>

        <div
          v-for="(role, ri) in roles"
          :key="ri"
          class="border-border-default bg-card-bg flex flex-col gap-4 rounded-lg border p-4"
          :data-test="`access-role-${ri}`"
        >
          <div class="flex flex-wrap items-end gap-3">
            <label class="flex flex-col gap-1 text-sm">
              <span class="text-text-label">Role name</span>
              <input
                :value="role.name"
                class="border-border-default bg-surface-base text-text-body h-9 w-56 rounded-md border px-2"
                placeholder="jarvis-owner"
                @change="renameRole(role, ($event.target as HTMLInputElement).value.trim())"
              />
            </label>
            <label class="flex min-w-0 flex-1 flex-col gap-1 text-sm">
              <span class="text-text-label">Description</span>
              <input
                v-model="role.description"
                class="border-border-default bg-surface-base text-text-body h-9 w-full rounded-md border px-2"
                placeholder="Owners of the Jarvis service"
              />
            </label>
            <OButton variant="ghost-destructive" size="sm" @click="removeRole(ri)">
              Delete role
            </OButton>
          </div>

          <!-- Stream rules -->
          <div class="flex flex-col gap-2">
            <div class="text-text-label text-sm font-medium">Streams this role can read</div>
            <div
              class="text-text-secondary grid grid-cols-[7rem_minmax(0,1fr)_minmax(0,1.4fr)_5rem] gap-2 text-xs"
            >
              <span>Type</span>
              <span>Stream name (* = any)</span>
              <span>Only these services (comma separated; empty = all rows)</span>
              <span></span>
            </div>
            <div
              v-for="(rule, si) in role.streams"
              :key="si"
              class="grid grid-cols-[7rem_minmax(0,1fr)_minmax(0,1.4fr)_5rem] items-center gap-2"
            >
              <select
                v-model="rule.type"
                class="border-border-default bg-surface-base text-text-body h-9 rounded-md border px-2 text-sm"
              >
                <option v-for="t in STREAM_TYPES" :key="t" :value="t">
                  {{ t === "*" ? "any type" : t }}
                </option>
              </select>
              <input
                v-model="rule.name"
                class="border-border-default bg-surface-base text-text-body h-9 rounded-md border px-2 text-sm"
                placeholder="jarvis_el"
              />
              <input
                v-model="rule.servicesText"
                class="border-border-default bg-surface-base text-text-body h-9 rounded-md border px-2 text-sm"
                placeholder="jarvis-el"
              />
              <OButton variant="ghost-muted" size="sm" @click="role.streams.splice(si, 1)">
                Remove
              </OButton>
            </div>
            <div>
              <OButton
                variant="ghost-primary"
                size="sm"
                @click="role.streams.push({ type: 'logs', name: '', servicesText: '' })"
              >
                Add stream
              </OButton>
            </div>
          </div>

          <!-- Folder rules -->
          <div class="flex flex-col gap-2">
            <div class="text-text-label text-sm font-medium">Dashboard folders</div>
            <p v-if="role.folders.length === 0" class="text-text-secondary m-0 text-xs">
              No folder: this role sees no dashboards.
            </p>
            <div
              v-for="(rule, fi) in role.folders"
              :key="fi"
              class="grid grid-cols-[minmax(0,1fr)_12rem_5rem] items-center gap-2"
            >
              <input
                v-model="rule.name"
                class="border-border-default bg-surface-base text-text-body h-9 rounded-md border px-2 text-sm"
                placeholder="Folder name (* = any)"
              />
              <label class="text-text-body flex items-center gap-2 text-sm">
                <input v-model="rule.edit" type="checkbox" />
                Editors may change
              </label>
              <OButton variant="ghost-muted" size="sm" @click="role.folders.splice(fi, 1)">
                Remove
              </OButton>
            </div>
            <div>
              <OButton
                variant="ghost-primary"
                size="sm"
                @click="role.folders.push({ name: '', edit: false })"
              >
                Add folder
              </OButton>
            </div>
          </div>
        </div>
      </section>

      <!-- Users -->
      <section class="flex flex-col gap-3">
        <h2 class="text-text-heading m-0 text-base font-semibold">Who has which role</h2>
        <p v-if="roles.length === 0" class="text-text-secondary m-0 text-sm">
          Add a role first.
        </p>
        <div v-else class="border-border-default bg-card-bg overflow-x-auto rounded-lg border">
          <table class="w-full border-collapse text-sm">
            <thead>
              <tr class="text-text-secondary text-left text-xs">
                <th class="px-4 py-2 font-medium">User</th>
                <th class="px-4 py-2 font-medium">Built-in role</th>
                <th class="px-4 py-2 font-medium">Access roles</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="user in users"
                :key="user.email"
                class="border-border-default border-t"
                :data-test="`access-user-${user.email}`"
              >
                <td class="text-text-body px-4 py-2">{{ user.email }}</td>
                <td class="text-text-secondary px-4 py-2">{{ user.baseRole || "not in this org" }}</td>
                <td class="px-4 py-2">
                  <div class="flex flex-wrap gap-x-4 gap-y-1">
                    <label
                      v-for="role in roles.filter((r) => r.name)"
                      :key="role.name"
                      class="text-text-body flex items-center gap-2"
                    >
                      <input
                        type="checkbox"
                        :checked="user.roles.includes(role.name)"
                        @change="toggleUserRole(user, role.name)"
                      />
                      {{ role.name }}
                    </label>
                    <span v-if="user.roles.length === 0" class="text-text-muted text-xs">
                      not restricted
                    </span>
                  </div>
                </td>
              </tr>
              <tr v-if="users.length === 0" class="border-border-default border-t">
                <td colspan="3" class="text-text-secondary px-4 py-3">
                  No editors or viewers in this organization yet.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-if="roles.length > 0" class="flex items-center gap-2">
          <input
            v-model="newUserEmail"
            class="border-border-default bg-surface-base text-text-body h-9 w-72 rounded-md border px-2 text-sm"
            placeholder="email of a user who has not signed in yet"
            @keyup.enter="addUser"
          />
          <OButton variant="outline" size="sm" @click="addUser">Add user</OButton>
        </div>
      </section>
    </div>
  </OPageLayout>
</template>
