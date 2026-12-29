import axios from "axios";
export const apiClient = axios.create({
  baseURL: "/api",
  timeout: 15000,
  withCredentials: true,
});
let csrf = "";
export const setCsrf = (value) => {
  csrf = value || "";
};
apiClient.interceptors.request.use((config) => {
  if (!["get", "head", "options"].includes(config.method))
    config.headers["X-CSRF-Token"] = csrf;
  return config;
});
apiClient.interceptors.response.use(
  (r) => r,
  (error) => {
    if (error.response?.status === 401 && !error.config.url.includes("/auth/"))
      window.dispatchEvent(new Event("session-expired"));
    return Promise.reject(error);
  },
);
export const errorText = (e) => {
  const d = e?.response?.data?.detail;
  return typeof d === "string"
    ? d
    : Array.isArray(d)
      ? d.map((x) => `${x.loc.slice(1).join(".")}: ${x.msg}`).join("; ")
      : "The request could not be completed. Try again.";
};
export const get = (path, params) =>
  apiClient.get(path, { params }).then((r) => r.data);
export const post = (path, data) =>
  apiClient.post(path, data).then((r) => r.data);
export const patch = (path, data) =>
  apiClient.patch(path, data).then((r) => r.data);
export const remove = (path, params) =>
  apiClient.delete(path, { params }).then((r) => r.data);
