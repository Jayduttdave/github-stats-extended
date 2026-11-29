import axios from "axios";

import { storeUser } from "./common/database.js";

/**
 * @typedef {object} GitHubUserResponse
 * @property {string} [login] GitHub login handle.
 */

/**
 * @typedef {object} GitHubAccessTokenResponse
 * @property {string} [access_token] OAuth access token.
 * @property {string} [scope] Granted OAuth scopes.
 */

/**
 * Given an access token, return the GitHub login (userId) or null if invalid.
 *
 * @param {string} accessToken GitHub access token.
 * @returns {Promise<string | null>} Login name or null if invalid access_token.
 */
async function getUserFromToken(accessToken) {
  /** @type {import("axios").AxiosResponse<GitHubUserResponse>} */
  const res = await axios.get("https://api.github.com/user", {
    headers: {
      Accept: "application/vnd.github.v3+json",
      Authorization: `bearer ${accessToken}`,
    },
  });

  return res.data.login || null;
}

/**
 * Exchanges OAuth code for access token and returns userId + accessToken.
 *
 * @param {string} code GitHub authentication code from OAuth process.
 * @param {boolean} privateAccess Whether private access was requested.
 * @returns {Promise<{ userId: string, accessToken: string, needDowngrade: boolean }>} Authenticated user info.
 */
async function githubAuthenticate(code, privateAccess) {
  const {
    OAUTH_CLIENT_ID: clientId,
    OAUTH_CLIENT_SECRET: clientSecret,
    OAUTH_REDIRECT_URI: redirectUri,
  } = process.env;
  if (!clientId || !clientSecret || !redirectUri) {
    throw new Error(
      "OAuth Error: One or more required environment variables (OAUTH_CLIENT_ID, OAUTH_CLIENT_SECRET, OAUTH_REDIRECT_URI) are not set.",
    );
  }

  const start = Date.now();
  const params = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    code,
    redirect_uri: redirectUri,
  });

  try {
    /** @type {import("axios").AxiosResponse<GitHubAccessTokenResponse>} */
    const res = await axios.post(
      "https://github.com/login/oauth/access_token",
      params.toString(),
      {
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
        },
      },
    );

    const body = res.data;
    const accessToken = body.access_token || null;

    if (!accessToken) {
      throw new Error(
        "OAuth Error: access_token missing from response: " +
          JSON.stringify(body),
      );
    }

    const userId = await getUserFromToken(accessToken);

    if (!userId) {
      throw new Error("OAuth Error: Invalid user_id/access_token");
    }

    // if user previously granted private access, then logged in via public flow
    const needDowngrade = Boolean(body.scope) && !privateAccess;

    console.log("GitHub Authentication", `${Date.now() - start} ms`);
    return { userId, accessToken, needDowngrade };
  } catch (err) {
    if (axios.isAxiosError(err) && err.response) {
      // eslint-disable-next-line preserve-caught-error
      throw new Error(`OAuth Error: ${err.response.status}`);
    }
    throw err;
  }
}

/**
 * Authenticate using the OAuth code and update DB with associated user info.
 *
 * @param {string} code GitHub authentication code from OAuth process.
 * @param {boolean} privateAccess Whether private access was requested.
 * @param {string} userKey User key to associate with the user.
 * @returns {Promise<{ userId: string, needDowngrade: boolean }>} User ID and downgrade status.
 */
export async function authenticate(code, privateAccess, userKey) {
  const { userId, accessToken, needDowngrade } = await githubAuthenticate(
    code,
    privateAccess,
  );
  await storeUser(userId, accessToken, userKey, needDowngrade || privateAccess);
  return { userId, needDowngrade };
}
