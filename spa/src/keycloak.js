import Keycloak from "keycloak-js";

export const config = {
  keycloakUrl: import.meta.env.VITE_KEYCLOAK_URL ?? "http://localhost:8080",
  realm: import.meta.env.VITE_KEYCLOAK_REALM ?? "oidc-lab",
  clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID ?? "lab-spa",
  apiUrl: import.meta.env.VITE_API_URL ?? "http://localhost:8000",
};

export const keycloak = new Keycloak({
  url: config.keycloakUrl,
  realm: config.realm,
  clientId: config.clientId,
});

export function initKeycloak() {
  return keycloak.init({
    onLoad: "check-sso",
    pkceMethod: "S256",
    silentCheckSsoRedirectUri: `${window.location.origin}/silent-check-sso.html`,
    checkLoginIframe: false,
  });
}

export function displayName() {
  const t = keycloak.idTokenParsed ?? {};
  return t.name || t.preferred_username || t.email || "користувач";
}
