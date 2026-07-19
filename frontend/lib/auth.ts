const COGNITO_URL = "https://cognito-idp.us-west-2.amazonaws.com/";
const CLIENT_ID = process.env.NEXT_PUBLIC_COGNITO_CLIENT_ID!;

async function cognitoPost(target: string, body: object): Promise<Record<string, unknown>> {
  const response = await fetch(COGNITO_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-amz-json-1.1",
      "X-Amz-Target": `AWSCognitoIdentityProviderService.${target}`,
    },
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error((data as { message?: string }).message || "Authentication error");
  }
  return data;
}

function store(key: string, value: string) {
  if (typeof window !== "undefined") localStorage.setItem(key, value);
}
function read(key: string): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(key);
}
function clear(...keys: string[]) {
  if (typeof window !== "undefined") keys.forEach((k) => localStorage.removeItem(k));
}

export async function login(email: string, password: string): Promise<string> {
  const data = await cognitoPost("InitiateAuth", {
    AuthFlow: "USER_PASSWORD_AUTH",
    ClientId: CLIENT_ID,
    AuthParameters: { USERNAME: email, PASSWORD: password },
  });
  const result = (data as { AuthenticationResult?: { IdToken: string; AccessToken: string; RefreshToken: string } }).AuthenticationResult;
  if (!result?.IdToken) throw new Error("No token received.");
  store("access_token", result.IdToken);
  store("cognito_access_token", result.AccessToken);
  store("cognito_refresh_token", result.RefreshToken);
  return result.IdToken;
}

export async function logout() {
  const accessToken = read("cognito_access_token");
  if (accessToken) {
    try { await cognitoPost("GlobalSignOut", { AccessToken: accessToken }); } catch { /* ignore */ }
  }
  clear("access_token", "cognito_access_token", "cognito_refresh_token");
}

export async function register(email: string, password: string, companyName: string): Promise<void> {
  await cognitoPost("SignUp", {
    ClientId: CLIENT_ID,
    Username: email,
    Password: password,
    UserAttributes: [
      { Name: "email", Value: email },
      { Name: "custom:company_name", Value: companyName },
    ],
  });
}

export async function verifyEmail(email: string, code: string): Promise<void> {
  await cognitoPost("ConfirmSignUp", {
    ClientId: CLIENT_ID,
    Username: email,
    ConfirmationCode: code,
  });
}

export async function getUserProfile(): Promise<{ email: string; name: string }> {
  const accessToken = read("cognito_access_token");
  if (!accessToken) return { email: "", name: "" };
  const data = await cognitoPost("GetUser", { AccessToken: accessToken });
  const attrs: Record<string, string> = {};
  for (const a of ((data as { UserAttributes?: { Name: string; Value: string }[] }).UserAttributes ?? [])) {
    attrs[a.Name] = a.Value;
  }
  return { email: attrs["email"] ?? "", name: attrs["name"] ?? "" };
}

export async function updateUserProfile(name: string): Promise<void> {
  const accessToken = read("cognito_access_token");
  if (!accessToken) throw new Error("Not authenticated.");
  await cognitoPost("UpdateUserAttributes", {
    AccessToken: accessToken,
    UserAttributes: [{ Name: "name", Value: name }],
  });
}

export async function changePassword(currentPassword: string, newPassword: string): Promise<void> {
  const accessToken = read("cognito_access_token");
  if (!accessToken) throw new Error("Not authenticated.");
  await cognitoPost("ChangePassword", {
    AccessToken: accessToken,
    PreviousPassword: currentPassword,
    ProposedPassword: newPassword,
  });
}

export async function getAccessToken(): Promise<string | null> {
  return read("access_token");
}

// Attempt a silent token refresh using the stored Cognito refresh token.
// Returns the new ID token on success, null if the refresh token is missing or expired.
export async function refreshToken(): Promise<string | null> {
  const refreshTok = read("cognito_refresh_token");
  if (!refreshTok) return null;
  try {
    const data = await cognitoPost("InitiateAuth", {
      AuthFlow: "REFRESH_TOKEN_AUTH",
      ClientId: CLIENT_ID,
      AuthParameters: { REFRESH_TOKEN: refreshTok },
    });
    const result = (data as { AuthenticationResult?: { IdToken: string; AccessToken: string } }).AuthenticationResult;
    if (!result?.IdToken) return null;
    store("access_token", result.IdToken);
    store("cognito_access_token", result.AccessToken);
    return result.IdToken;
  } catch {
    return null;
  }
}

// Clear all auth state and redirect to login (used when refresh fails).
export function forceLogout() {
  clear("access_token", "cognito_access_token", "cognito_refresh_token");
  if (typeof window !== "undefined") window.location.href = "/login";
}
