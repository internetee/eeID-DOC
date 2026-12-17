---

title: Estonian Internet Foundation's eeID Documentation

toc_footers:

- [Estonian Internet Foundation](https://internet.ee)
- [Sign Up for eeID](https://eeid.ee)
- [Powered by Slate](https://github.com/slatedocs/slate)
includes:

## search: true
code_clipboard: true

# Introduction

![eeID](images/eeid_logo.png)

Welcome to the Estonian Internet Foundation's eeID documentation! This document describes the technical characteristics of the Estonian Internet Foundation eeID services and includes advice for interfacing the client application with e-services. The Estonian Internet Foundation's eeID services offer a robust and secure framework for identity management, enabling both authentication and identification processes for users and organizations.

## Key Components



### [eeID Authentication Service](#eeid-authentication):

- The authentication service is based on the OpenID Connect protocol, which is an extension of the OAuth 2.0 framework. It provides a standardized method for verifying user identities across various applications and platforms.
- Users can authenticate using multiple methods, including Mobiil-ID, ID card, Smart-ID, EU-citizen cross-border authentication and FIDO2 Web Authentication (Passkey Authentication). This flexibility allows organizations and private individuals to choose the most suitable authentication method for their needs.
- The service issues identity tokens that contain essential user information, enabling applications to confirm identities and manage user access securely.



### [eeID Signing Service](#eeid-signing):

- The signing service produces qualified electronic signatures on documents, using the same methods users already authenticate with: Smart-ID, Mobile-ID and the ID card. A qualified signature is legally equivalent to a handwritten one across the EU.
- The result is an ASiC-E container with a long-term-valid signature — timestamped and with a revocation check embedded — which is what Estonian counterparties and the DigiDoc4 client expect.
- Signing runs either on a page eeID hosts, or headlessly against your own interface. In hash-only mode eeID is given the document's digests and never receives the document itself.



### [eeID Identification Service](#eeid-identification):

- The identification service complements the authentication service by providing an API for creating identification requests and verifying user identities based on specific criteria, such as unique identifiers (subject) or personal details (name).
- Organizations can initiate identification requests to confirm user identities. eeID records whether the authenticated data matches the claims you provided (`claims_matched`), but **authentication success is separate from business match** — your service decides how to handle mismatches (for example manual review, approval, or rejection).
- This service is particularly valuable in sectors that require stringent identity verification, such as finance, healthcare, government, and domain registries, especially in light of the recently applied [NIS2 directive](https://digital-strategy.ec.europa.eu/en/policies/nis2-directive), which emphasizes the importance of robust cybersecurity measures and identity verification processes.
- By streamlining the identification process, the service enhances security and efficiency, allowing organizations to manage user verification seamlessly.



# OpenID Connect

The eeID is based on the [OpenID Connect protocol (OIDC)](https://openid.net/developers/how-connect-works/), which is built on top of the [OAuth 2.0](https://oauth.net/2/) authorization framework. It's designed to provide a secure and standardized way to authenticate users and obtain their basic profile information. OIDC is commonly used in applications that require user authentication, such as web and mobile applications.

Limited subset from standards was chosen and some adjustments were made. The main selections and adjustments compared to the full [OpenID Connect protocol](https://openid.net/specs/openid-connect-core-1_0.html) are the following:

- The services support the authorization code flow. The authorization code flow is deemed the most secure option and is thus appropriate for public services.
- All information about an authenticated user is transferred to the application in an ID token.
- The [eIDAS assurance level](https://ec.europa.eu/digital-building-blocks/sites/display/DIGITAL/eIDAS+Levels+of+Assurance) is also transferred to the application if it is known (in the `acr` statement).
- The authentication method is selected by the user in the authentication service or by the interfaced client with the scope parameter.
- Cross-border authentication based on the technical specification of [eIDAS](https://digital-strategy.ec.europa.eu/en/policies/discover-eidas).
- Dynamic registration of the client application is not supported. The client application is registered in [eeID manager](https://eeid.ee) by a separate procedure.



# Getting Started



## Creating an account

To get started with eeID, you'll need to create a free personal account and verify your email address.
Every person who uses eeID signs in to a user account. Your user account is your identity on eeID and has a personal profile.

1. Navigate to [https://eeid.ee/](https://eeid.ee/).
2. You have two options to create an account:



### Option 1: Create Account Form

1. Click `CREATE AN ACCOUNT`.
2. Fill in the registration form with your:
  - Email address
  - Password (must be at least 8 characters)
  - First name
  - Last name
  - Phone number
  - Country
3. Accept the Terms and Conditions.
4. Click `SIGN UP`.
5. Verify your email address by clicking the link sent to your inbox.



### Option 2: Sign in with eeID Authentication

1. Click `SIGN IN WITH eeID`.
2. Choose your preferred authentication method:
  - ID card
  - Mobile-ID 
  - Smart-ID
  - EU citizen authentication
  - Passkey
3. Complete the authentication process
4. After successful authentication, you'll be redirected to a pre-filled registration form containing your:
  - First name
  - Last name
  - Personal identification code
  - Country
5. Complete any remaining required fields:
  - Email address
  - Phone number
6. Accept the Terms and Conditions
7. Click `Create Account`
8. Verify your email address by clicking the link sent to your inbox.

After creating your account and verifying your email, you can log in and start using eeID services.

## Types of accounts



### User accounts

If you signed up for your own account on eeID, you are using a personal account. Personal accounts represent individual users and have a unique profile with verified identity information. With a personal account, you can:

- Create and manage your own services
- Join or create organizations
- Authenticate using various methods (ID card, Mobile-ID, Smart-ID, etc.)
- Create and manage passkeys for passwordless authentication

All personal accounts can own an unlimited number of services.

### Organization accounts

Organization accounts enable teams to work together on shared services under a single account. They provide an effective way for businesses, non-profits, and other groups to collectively manage their services.

Like user accounts, organizations can own services. However, you cannot sign in directly to an organization. Instead, each person signs in to their personal user account, and any actions the person takes on organization resources are attributed to their user account. Each user can be a member of multiple organizations.

The users within an organization can be given different roles, which grant different levels of access to the organization and its data:

- **Organization Owner**: Has complete administrative access to the organization, including the ability to edit organization data, add/remove members and manage billing. For security reasons, it's recommended to have at least two organization owners.
- **Organization Member**: The default role with permissions to create and update services and view authentication information.

All organizations can own an unlimited number of services, making them suitable for businesses of any size.

## Creating a new organization

When you create a new organization, it doesn't have any services associated with it. For more information on adding services to your organization, see [Creating a new service](#creating-a-new-service) and [Transferring a service](#transferring-a-service).

1. From the main menu select `Organizations` to go to the organization management view. Click on `+ Create New Organziation`.
2. Follow the prompts to create your organization:

- **Organization name** - enter the name for your organization.
- **Contact email** - enter the email address that will be used for communications regarding the organization and its services.
- **Description** - provide a brief description of your organization and its purpose.
- **URL** - enter your organization's website URL (optional).
- **Locale** - select the preferred language for communications with your organization.



## Setting your billing info

Your account's billing info is where eeID sends receipts and other billing-related information. You can set up billing information for both personal and organization accounts.

### For personal accounts:

1. From the main menu select `Account` to go to your profile view
2. Click `Edit details`
3. Under `Billing data` fill in the following information:
  - Billing recipient name*
  - Billing email address*
  - IBAN (for automatic payments)
  - Country*
  - VAT number (if applicable)
  - Registration code
  - Street address
  - City
  - Postal code



### For organization accounts:

1. Navigate to your organization by either:
  - Selecting `Organizations` from the main menu and clicking the organization name, or
  - Using the account dropdown menu in the top navigation bar
2. Click `Account` followed by `Settings`.
3. Locate the `Billing data` section and complete the required billing information fields.

Fields marked with * are required. Organization owners can edit billing information, while regular members can only view it.

You can also enable automatic balance reloading for both personal and organization accounts to ensure uninterrupted service.

## Creating a new service

You can create a new service on your personal account or any organization where you have sufficient permissions.

1. From the main menu select `Services` to go to the service management view. Click on `+ Create New Service`.

![Create New Service](images/create_new_service.png)

1. Fill in the form

![New Service Form](images/new_service_form.png)

1. All the fields must be valid to proceed.

- **Type** - enter the type of your service (`Authentication`, `Identification` or `Signing`). A signing service has its own, shorter form — see [Setting up a signing service](#setting-up-a-signing-service).
- **Owner** - select who will own this service - either your personal account or an organization you belong to. The owner will be responsible for managing the service settings, billing, and access control.
- **Service name** - enter the name for your service. NB! This will ultimately appear in-front of your customers. You can provide translations of the service name in multiple languages (English, Estonian, and Russian) by clicking the "Update name translations" link below the service name field. This allows your service to display a localized name to users based on their language preference. If translations are not provided, the default service name will be used.
- **Description** - provide a brief description of your service. It should be concise, ideally one sentence.
- **Approval description** - in this field, provide details about what you are building and who your target customers are.
- **Redirection URLs** (`Authentication`) - specify one or more URLs where users should be redirected to after they have been authenticated. You can enter multiple URLs by placing each URL on a separate line in the textarea field. If you do not know what you will use, just enter `http://localhost/callback` for now. The value can be changed later if needed. NB! Ensure that redirect URLs use the HTTPS protocol. HTTP is only permitted for local development environments (e.g., localhost).
- **Webhook URL** (`Identification`) - specify the URL where the service will send notifications about the status of identification requests. This is a critical field for services that require real-time updates on the verification process. Ensure the provided URL is secure (HTTPS) and can handle incoming requests. The path must contain `eeid/webhooks/identification_requests`.
- **Environment** - indicate the environment in which you will be using the service. `Test` is free and used for testing purposes.
- **Authentication scope** - choose the authentication scope you wish to support. See the [Authentication scope](#authentication-scope) section for more details. The following scopes are supported: `openid`, `webauthn`, `phone` and `email`.
- **Authentication methods** - choose the authentication methods you wish to support. You can select one or more methods based on your preferred country.
- **Consent screen** (`Authentication`) - configure it to skip the "consent screen", which is the screen where the user must explicitly agree to giving the service access to their data and allow perform operations on their behalf.
- **Choose logo** (`Authentication`) - upload a logo for your service.
- **Age restriction** (`Authentication`, optional) - enable age restriction and set a minimum age for your service. When enabled, eeID checks the authenticated user's date of birth against the configured minimum age before finalizing consent. If the requirement is not met, the authorization is rejected and the client application receives an `access_denied` error.
**NB!** The date of birth is not available for every authentication method: Latvian eParaksts, ID cards other than Estonian and Belgian ones, and Smart-ID users with a new-format Latvian personal code (starting with 32) whose certificate does not contain the date of birth. When age restriction is enabled, eeID cannot verify the age of these users and rejects their authentication with an `access_denied` error. If your service must accept them, leave age restriction disabled and check the age in your application.
- **Submission** - review all the details entered in the form, and if everything is correct, click on `SUBMIT FOR APPROVAL` to submit your service.

Once you submit the form, it will be reviewed by the service administrators
at the [Estonian Internet Foundation](https://www.internet.ee/)
They will assess the details provided in your application to ensure
they meet the necessary criteria and adhere to the [terms of use](https://meedia.internet.ee/files/Terms_of_use_eeID.pdf).
If your application meets all the requirements, it will be approved and you will be provided with the `Client ID` and `Secret`.
In case there are issues or discrepancies in your application, it might be rejected.
After the review process is completed, you will receive a notification regarding the
status of your application. This notification will inform you whether your application has
been approved or rejected.

## Transferring a service

You can transfer services between your personal account and organization accounts. After transferring a service, the new owner will have full administrative access to manage the service's settings and resources. During the transfer process, you have the option to rename the service if desired.

Before transferring a service, ensure you meet these requirements:

- You must be the owner of the service you want to transfer
- The recipient (user or organization) must have permissions to create services
- The receiving account cannot have an existing service with the same name
- You can transfer a service owned by an organization to your personal account or to another organization only if you have an owner role in the source organization

Note that when a service is transferred, all new transactions and authentication records will also be transferred to the new owner. A signing service's signings move with it too; charges made before the transfer stay with the previous owner.

1. Navigate to the main page of the service.
2. Under your service name, click `Transfer Service`.
3. Select the dropdown menu and click an organization or a user.
4. Optionally, in the "Service name" field, type a new name for the service.
5. Click `Submit`



# Authentication scope

By default, the eeID services facilitate the following authentication scope:

- `openid` - compulsory (required by the OpenID Connect protocol).
- `phone` - can be used to request the user’s phone number in the identity token. This option is targeted for client applications that use i.e Mobile-ID, which requires user’s phone number for input, as a means for giving digital signatures. The claims `phone` and `phone_number_verified` are issued in the identity token. For example:

```shell
"sub": "EE60001019906",
"phone_number": "+37200000766",
"phone_number_verified": true
```

- `email` - can be used to request the user’s e-mail address in the identity token. eeID does not look up or generate an e-mail address: the claims `email` and `email_verified` are issued only when the authentication method itself provides an address. For example:

```shell
"sub": "EE60001019906",
"email": "60001019906@eesti.ee",
"email_verified": false
```

The `email` claim is not always present, even when the `email` scope is granted:

- **ID-card** - the address is read from the authentication certificate, if the certificate contains one. Many current Estonian ID-card certificates do not, so the claim is often missing. When present, `email_verified` is `false`.
- **Smart-ID and Mobile-ID** - these services do not provide an e-mail address, so the claim is never issued.

 There is no service setting or request parameter that makes eeID always issue the claim. Do not use `email` to match users to accounts - use the `sub` claim, which is always present and unique to the person.

- `webauthn` - authentication scope leverages passkeys, a cutting-edge technology that replaces traditional passwords with a more secure and user-friendly approach. Passkeys, as described in [FIDO Alliance's Passkeys 101](https://fidoalliance.org/passkeys-101/), utilize public key cryptography to enable users to authenticate using local authenticators such as biometrics, security keys, or other trusted devices. This method simplifies the authentication process while significantly enhancing security, providing a seamless and secure experience for users across the web.



## Passkeys

Passkeys provide a convenient way to streamline future authentications after initial identity verification. They leverage the [WebAuthn](https://en.wikipedia.org/wiki/WebAuthn) standard to allow users to authenticate using their device's built-in security features like fingerprint sensors, facial recognition, or PIN codes.

### What are Passkeys in eeID?

After authenticating through eeID's primary authentication methods (like Mobile-ID, Smart-ID, or ID-card), users can create a passkey - a cryptographic credential tied to their verified identity. This passkey can then be used for subsequent authentications from the same device, making the process faster while maintaining security. The passkey works by creating a cryptographic key pair where the private key stays securely on the user's device.

### Key Benefits

- **Streamlined Re-authentication**: Once identity is verified through eeID's primary methods, subsequent logins can be completed quickly using device biometrics or PIN
- **Device-Specific Security**: Passkeys are securely stored on user devices and can't be phished or compromised
- **Convenience**: Eliminates the need to repeatedly use primary authentication methods while maintaining security
- **Multi-device Support**: Passkeys can be synchronized across a user's trusted devices through cloud services
- **Enhanced User Experience**: Provides a faster authentication option while preserving eeID's strong identity verification



### How They Work with eeID

1. User first authenticates using a primary eeID method to verify their identity
2. User can then create a passkey for that device
3. For future authentications from that device, user can choose to use their passkey
4. Authentication is completed by using the device's built-in authenticator (fingerprint, face, or PIN)

Passkeys complement eeID's existing authentication methods by providing a secure and convenient option for subsequent authentications while maintaining the high security standards required for identity verification.

## Creating a passkey

1. **Initial Authentication**

Before creating a WebAuthn credential (passkey), users must first verify their identity using an authentication method provided by the eeID service or, if unavailable, an AI-powered identity verification platform ([Veriff](https://www.veriff.com/)). This step is crucial for ensuring the user's identity is securely verified through a recognized and trusted authentication method.

1. **eeID as Identity Provider**

Once the initial authentication is successful, the eeID service acts as an identity provider.
In this role, it verifies and stores the authenticated data, establishing a secure and
trusted identity framework for the user.

1. **Creating the Webauthn Credential (passkey)**

Following the successful authentication through eeID,
the user can proceed to create a passkey. This process involves:

- **Registering a Local Authenticator.** The user will register a local authenticator,
  such as a biometric identifier (fingerprint, facial recognition, etc.) or a security key.
- **Public Key Cryptography.** The WebAuthn method leverages public key cryptography,
  where a private key is stored on the user's local device, and a public key is
  stored on the server. This setup ensures a secure and password-less authentication process.
- **Credential ID.** Upon successful registration, a unique Credential ID is generated, which will be used for future authentications.

1. **Future Authentications**

  
With the passkey created, the user can now use this method for future authentications. When logging in:

- The user will be prompted to authenticate using their local authenticator.
- The server verifies the authentication using the stored public key, ensuring a secure and swift login process.



## Deleting a passkey

It's important to manage your passkeys securely. You may want to delete a passkey if:

- Your device has been lost or stolen
- You no longer use a particular device
- You suspect unauthorized access
- You're selling or giving away a device
- You want to refresh your security credentials

There are two ways to remove passkeys, each affecting different parts of the credential pair:

1. **Device-specific Deletion**

  
This removes the private key stored on your device. You should do this before selling/disposing of devices:

- For Windows: Navigate to Settings > Accounts > Passkeys to manage your passkeys. For detailed instructions, see the [Windows Passkey Management Guide](https://support.microsoft.com/en-us/windows/manage-your-passkeys-in-windows-6a70599a-25e1-4461-86be-d67d1023c69f)
- For macOS: Go to the Passwords app on your Mac. For detailed instructions, see the [macOS Passkey Management Guide](https://support.apple.com/guide/passwords/remove-mchl77e2cb66/mac)
- For iOS: Go to the Passwords app. For detailed instructions, see the [iOS Passkey Management Guide](https://support.apple.com/en-us/104955)
- For Android: Go to Google Account > Security > Passkeys and security keys. For detailed instructions, see the [Android Passkey Management Guide](https://support.google.com/accounts/answer/13548313?hl=en)
- For Chrome: Go to Settings > Autofill and passwords > Passkeys. For detailed instructions, see the [Chrome Passkey Management Guide](https://support.google.com/chrome/answer/13168025?hl=en)

  
  
2. **eeID Manager Deletion**  
This removes the public key stored on eeID servers, effectively invalidating the credential pair: - Log in or create a personal account in [eeID Manager](https://eeid.ee) - Navigate to your Account page - Under "Sign in and security", click `Show Passkeys` - Find the passkey you want to remove and click the delete button - Confirm the deletion

For maximum security when compromised:

1. Delete the passkey from your device to remove the private key
2. Delete it from eeID Manager to remove the public key
3. Create a new passkey after authenticating with a primary method

Note that deleting a passkey means you'll need to use a primary authentication method (like Mobile-ID or Smart-ID) for your next sign-in from that device. This is a security measure to ensure only you can create new passkeys for your account.

If you suspect unauthorized access, you should delete the passkey immediately through eeID Manager even if you don't have access to the device. This will prevent anyone from using that passkey to access your account, as the public-private key pair must both be valid for authentication to succeed.

# eeID Authentication



## Requests



### Authentication request

An authentication request is a HTTP GET request by which the user is redirected from the client application to the eeID server for authentication.

URL: `https://auth.eeid.ee/hydra-public/oauth2/auth`

Required query parameters:

- `client_id` - service identifier issued upon registration of the client application in eeID portal
- `state` - security code against false request attacks (cross-site request forgery CSRF)
- `redirect_uri` - redirect_uri
- `response_type` - determines the manner of communication of the authentication result to the server, must be equal to `code`
- `scope` - authentication scope. The scope must correspond to the authentication scope selected while registering the service.

Optional query parameters:

- `ui_locales` - selection of the user interface language. The following languages are supported: `et`, `en`, `ru`
- `country` - preselects the country on the eeID authentication page. Use an ISO 3166-1 alpha-2 country code in uppercase, for example `EE`, `LV`, `LT`, `SE`. If the provided country is not supported by the service configuration, eeID ignores the parameter.
- `nonce` - unique parameter which helps to prevent replay attacks based on the protocol
- `code_challenge_method` - required for [PKCE](#pkce-proof-key-for-code-exchange)/public clients, must be `S256`
- `code_challenge` - required for [PKCE](#pkce-proof-key-for-code-exchange)/public clients, base64url-encoded SHA-256 hash of `code_verifier`

An example of an authentication request:

```shell
GET https://auth.eeid.ee/hydra-public/oauth2/auth?client_id=oidc-b8ab3705-c25f-4271-b87d-ecf190aa4982-11
&redirect_uri=https%3A%2F%2Feservice.institution.ee%2Fcallback
&response_type=code
&scope=openid%20webauthn
&state=f3b2c3e7f4cf0bed3a783ed6ece617e3
&country=LV
```

  
Example for [PKCE](#pkce-proof-key-for-code-exchange)/public client:

```shell
GET https://auth.eeid.ee/hydra-public/oauth2/auth?client_id=oidc-b8ab3705-c25f-4271-b87d-ecf190aa4982-11
&redirect_uri=https%3A%2F%2Feservice.institution.ee%2Fcallback
&response_type=code
&scope=openid
&state=f3b2c3e7f4cf0bed3a783ed6ece617e3
&code_challenge_method=S256
&code_challenge=R8Kf3up4QxQhM9E7Q4P1H0IrbIee8f4Y2m5kY2C4QGA
```



### Redirect request

The redirect request is a HTTP GET request which is used to redirect the user back to the return address entered upon registration of the client application in [eeID manager](https://eeid.ee). In the redirect request an authorization code is sent to the client application, based on which the client application will request the access token in order to get personal identification code, name and other attributes of the authenticated person. The security code state received in the authentication request is mirrored back. Read more about forming and verifying state from [Protection against false request attacks](#protection).

An example of a redirect request:

```shell
GET https://eservice.institution.ee/callback?code=71ed5797c3d957817d31&
state=OFfVLKu0kNbJ2EZk
```

  
Request might contain other URL parameters, that client application must ignore.

If eeID is unable to process an authentication request - there will be an error in the request. eeID transfers an error message (URL parameter `error`) and the description of the error (URL parameter `error_description`) in the redirect request:

```shell
GET https://eservice.institution.ee/callback?error=invalid_scope&error_description=
The+requested+scope+is+invalid%2C+unknown%2C+or+malformed.+The+OAuth+2.0+Client+is+not+allowed+to+request+scope+%27invalid_scope%27.
&state=0b60fe50138f8fdd56afd2a6ab7a40f9
```

  
If the service has age restriction enabled and the authenticated user does not meet the configured minimum age, eeID returns an authorization error. The same error, with `error_description=Date+of+birth+is+missing.`, is returned when the user's date of birth is not available:

```shell
GET https://eservice.institution.ee/callback?error=access_denied&error_description=
User+must+be+at+least+18+years+old.
&state=0b60fe50138f8fdd56afd2a6ab7a40f9
```

  
Redirect request errors can be caused by both technical issues (for example, misconfiguration) and policy decisions (for example, age restriction). The client application should always check whether an `error` parameter is present and handle it accordingly.

### Identity token request

The identity token request is an HTTP POST request which is used by the client application to request the identity token from the login server of eeID.

An example of an identity token request:

```shell
POST https://auth.eeid.ee/hydra-public/oauth2/token
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
Content_Type: application/x-www-form-urlencoded
```

```shell
grant_type=authorization_code&
code=71ed5797c3d957817d31&
redirect_uri=https%3A%2F%2Feservice.institution.ee%2Fcallback
```

  
There are two supported client authentication modes for token request:

1. **Confidential client** (`token_endpoint_auth_method=client_secret_basic`):
  include `Authorization: Basic base64(<client_id>:<client_secret>)`.
2. **Public PKCE client** (`token_endpoint_auth_method=none`):
  do not send client secret, send `client_id` and `code_verifier` in request body.

The body of the HTTP POST request must be presented in a serialised [format](https://openid.net/specs/openid-connect-core-1_0.html#FormSerialization) based on the OpenID Connect protocol. The body of the request must include the `code` received from the authentication service.

The body of the request must include the following parameters:


| Element         | Description                                                                                |
| --------------- | ------------------------------------------------------------------------------------------ |
| `grant_type`    | The `authorization_code` value required based on the protocol                              |
| `code`          | The authorization code received from the authentication service                            |
| `redirect_uri`  | The redirect URL sent in the authorisation request                                         |
| `client_id`     | Required for public PKCE clients                                                           |
| `code_verifier` | Required for public PKCE clients. Must match the `code_challenge` sent in the auth request |


PKCE/public client token request example:

```shell
POST https://auth.eeid.ee/hydra-public/oauth2/token
Content-Type: application/x-www-form-urlencoded
```

```shell
grant_type=authorization_code&
client_id=oidc-b8ab3705-c25f-4271-b87d-ecf190aa4982-11&
code=71ed5797c3d957817d31&
redirect_uri=https%3A%2F%2Feservice.institution.ee%2Fcallback&
code_verifier=Z1YvSmg2a3R0R0l0Y1VxV1A4N3hGQ09mR2xPZTlQd3Y5bnN4WDBqYl91QkN4VQ
```

PKCE requirement follows OAuth2 Authorization Code + PKCE best practices. For flow details and rationale, see Ory documentation: [OAuth2 authorization code flow](https://www.ory.com/docs/oauth2-oidc/authorization-code-flow).

The server verifies that the identity token is requested by the right application and issues the identity token included in the response body. The response body uses JSON format consisting four elements:


| Element        | Description                                                                                                                          |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `access_token` | OAuth 2.0 access certificate. With access token the client application can issue authenticated user’s data from `userinfo` endpoint. |
| `token_type`   | OAuth 2.0 access token type with bearer value                                                                                        |
| `expires_in`   | The validity period of the OAuth 2.0 access token                                                                                    |
| `id_token`     | Identity token. Presented in [JWS Compact Serialization](https://tools.ietf.org/html/rfc7515#section-3.1) form                       |


The identity token is a certificate of the fact of authentication issued by eeID. The identity token is issued in [JSON Web Token](https://jwt.io/), JWT format. The identity token is always [signed](https://tools.ietf.org/html/rfc7515#section-5.2). Example: 

```json
{
  "jti": "0c597356-3771-4315-a129-c7bc1f02a1b2",
  "iss": "https://auth.eeid.ee",
  "aud": "oidc-b8ab3705-c25f-4271-b87d-ecf190aa4982-12",
  "exp": 1530295852,
  "iat": 1530267052,
  "nbf": 1530266752,
  "sub": "EE60001019906",
  "profile_attributes": {
    "date_of_birth": "2000-01-01",
    "family_name": "O’CONNEŽ-ŠUSLIK TESTNUMBER",
    "given_name": "MARY ÄNN"
  },
  "amr": [
    "mID"
  ],
  "state": "1OnH3qwltWy81fKqcmjYTqnco9yVQ2gGZXws/DBLNvQ=",
  "nonce": "",
  "at_hash": "X0MVjwrmMQs/IBzfU2osvw=="
}
```

  
The following claims are presented in the identity token:


| JSON element (claim)               | Description                                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `jti`                              | Identity token identifier                                                                                                                                                                                                                                                                                                                                                    |
| `iss`                              | Issuer of the certificate                                                                                                                                                                                                                                                                                                                                                    |
| `aud`                              | ID of a client application that requested authentication (the value of `client_id` field specified upon directing the user to the authentication process)                                                                                                                                                                                                                    |
| `exp`                              | `1530295852` - expiration time of the certificate (in Unix epoch format)                                                                                                                                                                                                                                                                                                     |
| `iat`                              | `1530295852` - time of issue of the certificate (in Unix epoch format)                                                                                                                                                                                                                                                                                                       |
| `nbf`                              | `1530295852` - validity start time of the certificate (in Unix epoch format)                                                                                                                                                                                                                                                                                                 |
| `sub`                              | The identifier of the authenticated user (personal identification code or eIDAS identifier) with the prefix of the country code of the citizen (country codes based on [the ISO 3166-1 alpha-2 standard](https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2#:~:text=ISO%203166%2D1%20alpha%2D2%20codes%20are%20two%2Dletter,special%20areas%20of%20geographical%20interest.)). |
| `profile_attributes`               | The data of the authenticated user, including the eIDAS attributes                                                                                                                                                                                                                                                                                                           |
| `profile_attributes.date_of_birth` | `2000-01-01` - the date of birth of the authenticated user in the ISO_8601 format. Omitted when the authentication method does not provide it (see the note under *Age restriction* in [Creating a new service](#creating-a-new-service)).                                                                                                                                   |
| `profile_attributes.given_name`    | The first name of the authenticated user                                                                                                                                                                                                                                                                                                                                     |
| `profile_attributes.family_name`   | The surname of the authenticated user                                                                                                                                                                                                                                                                                                                                        |
| `amr`                              | The authentication method used for user authentication. Example values: `mID` - Mobile-ID, `idcard` - Estonian ID card, `eIDAS` - cross-border, `smartid` - Smart-ID                                                                                                                                                                                                         |
| `acr`                              | `high` - level of authentication based on the eIDAS LoA (level of assurance). Possible values: `low`, `substantial`, `high`                                                                                                                                                                                                                                                  |
| `state`                            | The authentication request's `state` parameter value                                                                                                                                                                                                                                                                                                                         |
| `nonce`                            | The authentication request's `nonce` parameter value. Value is present only in case the `nonce` parameter was sent in the authentication request                                                                                                                                                                                                                             |
| `at_hash`                          | The access token hash (not used)                                                                                                                                                                                                                                                                                                                                             |
| `email`                            | The user's e-mail address, issued only if the `email` scope was requested and the authentication method provided an address (never for Smart-ID or Mobile-ID). See [Authentication scope](#authentication-scope)                                                                                                                                                             |
| `email_verified`                   | `false` - the e-mail address of the user has not been verified                                                                                                                                                                                                                                                                                                               |
| `phone_number`                     | `+37200000766` - the phone number is presented in E.164 format and prefixed by a country code (if present)                                                                                                                                                                                                                                                                   |
| `phone_number_verified`            | `true` - the ownership of the phone number to the authenticating user has been confirmed                                                                                                                                                                                                                                                                                     |


Identity token might consist of other OpenID Connect protocol based fields that are not supported by eeID.

The client application must obtain the identity token immediately or within `30` seconds (before the expiry time of the identity token).

### User info request

User info request enables requesting information about an authenticated user based on a valid `OAuth 2.0` access token. The request must be done by using the HTTP GET method. The access token must be presented to the user info endpoint in the HTTP header by using [the Bearer Token method](https://tools.ietf.org/html/rfc6750#section-2.1) or as a [URLi parameter](https://tools.ietf.org/html/rfc6750#section-2.3).

Example 1 - transferring an access certificate in the `Authorization` header:

```shell
GET https://auth.eeid.ee/hydra-public/userinfo
Auhtorization: Bearer AT-20-qWuioSEtFhYVdW89JJ4yWvtI5SaNWep0
```

  
Example 2 – transferring of access certificate as an `access_token` parameter:

```shell
GET https://auth.eeid.ee/hydra-public/userinfo?access_token=AT-20-qWuioSEtFhYVdW89JJ4yWvtI5SaNWep0
```

  
The valid access token response is provided in the JSON format. Example:

```json
{
  "acr": "high",
  "auth_time": 1694591147,
  "authentication_type": "SMART_ID",
  "date_of_birth": "2000-01-01",
  "expiration_time": 1851935057,
  "family_name": "O’CONNEŽ-ŠUSLIK TESTNUMBER",
  "given_name": "MARY ÄNN",
  "sub": "EE60001019906",
}
```

  
The claims included in the response are issued based on the identity token.


| JSON element (claim)  | Description                                                                                                                                                                                                                                                                                                                                                                 |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `auth_time`           | The time of successful authentication of the user                                                                                                                                                                                                                                                                                                                           |
| `sub`                 | The identifier of the authenticated user (personal identification code or eIDAS identifier) with the prefix of the country code of the citizen (country codes based on [the ISO 3166-1 alpha-2 standard](https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2#:~:text=ISO%203166%2D1%20alpha%2D2%20codes%20are%20two%2Dletter,special%20areas%20of%20geographical%20interest.)) |
| `authentication_type` | The authentication method used for user authentication. Example values: `MOBILE_ID` - Mobile-ID, `ID_CARD` - Estonian ID card, `SMART_ID` - Smart-ID, `WEBAUTHN` - Fido Webauthn                                                                                                                                                                                            |
| `acr`                 | `high` - level of authentication based on the eIDAS LoA (level of assurance). Possible values: `low`, `substantial`, `high`                                                                                                                                                                                                                                                 |
| `date_of_birth`       | The date of birth of the authenticated user in the ISO_8601 format. Omitted when the authentication method does not provide it                                                                                                                                                                                                                                              |
| `expiration_time`     | The expiration time of the user information in seconds since the Unix epoch (UTC). Provided if available. This value is typically determined by the validity period of the user's identity document or authentication certificate                                                                                                                                           |
| `given_name`          | The first name of the authenticated user                                                                                                                                                                                                                                                                                                                                    |
| `family_name`         | The surname of the authenticated user                                                                                                                                                                                                                                                                                                                                       |


Response body might contain other fields, that client application may ignore.

In case the access token presented to the user information endpoint is missing or is expired, an error code and a brief description 
about the error are returned:

```json
{
  "error": "invalid_token",
  "error_description": "Token expired. Access token expired at '2022-10-07 14:55:34 +0000 UTC'."
}
```



## PKCE (Proof Key for Code Exchange)

[PKCE](https://datatracker.ietf.org/doc/html/rfc7636) is a security extension for OAuth2 Authorization Code flow. It protects public clients (for example SPA, mobile app, desktop app) from authorization code interception attacks.

In PKCE flow, the client:

1. Generates a random `code_verifier`
2. Calculates `code_challenge` from that verifier using SHA-256 (`S256`)
3. Sends `code_challenge` in authorization request (`/oauth2/auth`)
4. Sends original `code_verifier` in token request (`/oauth2/token`)

The authorization server validates that `code_verifier` matches the original `code_challenge`. If it does not match, token issuance fails.

### Which mode to choose in eeID Manager

- Use `token_endpoint_auth_method=none` for public PKCE clients.
- Use `token_endpoint_auth_method=client_secret_basic` for confidential server-side clients that can safely store a client secret.



### Minimal PKCE checklist

- Authorization request must include:
  - `code_challenge_method=S256`
  - `code_challenge=<base64url(sha256(code_verifier))>`
- Token request must include:
  - `grant_type=authorization_code`
  - `client_id`
  - `code`
  - `redirect_uri`
  - `code_verifier`
- For PKCE/public clients, do not send client secret.



### Why this matters

Without PKCE, a stolen authorization code can be exchanged for tokens by an attacker. PKCE binds the code exchange to the same client that initiated the login flow.

## Protection

The client application must implement protective measures against false request attacks (cross-site request forgery, CSRF). 
This can be achieved by using `state` security code. Using `state` is compulsory.

Using `state` with a cookie set on the client application side means that the client application itself does not have to remember the state parameter value. The process is described below.

The `state` security code is used to combat falsification of the redirect request following the authentication request. 
The client application must perform the following steps:

1. Generate a random hexadecimal state session key, for example of the length of 32 characters: `07f19702e7e9591c6fa2554e1fcf5f4a` (referred to as `R`).
2. Add an order to set a cookie for the client application domain with a value of R immediately before making the authentication request, for example:

`Set-Cookie ESERVICE=07f19702e7e9591c6fa2554e1fcf5f4a; HttpOnly`
Where `ESERVICE` is a freely selected cookie name. The `HttpOnly` attribute must be applied to the cookie.

1. Set the following value, in the authentication request, for the `state` parameter calculated based on section 1:

```shell
state=07f19702e7e9591c6fa2554e1fcf5f4a
```

  
Length of state parameter must be minimally 8 characters. In the course of processing the redirect request, the client application must:

1. Take the `ESERVICE` value of the cookie received with the request.
2. Verify that the `ESERVICE` value matches the state value mirrored back in the redirect request.

The redirect request may only be accepted if the checks described above are successful. 
The key element of the process described above is connection of the `state` value with the session. This is achieved by using a cookie.

## Endpoints and timeouts



### Production service


| Endpoint             | URL                                                                                                                                      |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| server discovery     | [https://auth.eeid.ee/hydra-public/.well-known/openid-configuration](https://auth.eeid.ee/hydra-public/.well-known/openid-configuration) |
| public signature key | [https://auth.eeid.ee/hydra-public/.well-known/jwks.json](https://auth.eeid.ee/hydra-public/.well-known/jwks.json)                       |
| authorization        | [https://auth.eeid.ee/hydra-public/oauth2/auth](https://auth.eeid.ee/hydra-public/oauth2/auth)                                           |
| token                | [https://auth.eeid.ee/hydra-public/oauth2/token](https://auth.eeid.ee/hydra-public/oauth2/token)                                         |
| userinfo             | [https://auth.eeid.ee/hydra-public/userinfo](https://auth.eeid.ee/hydra-public/userinfo)                                                 |




### Test service


| Endpoint             | URL                                                                                                                                                |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| server discovery     | [https://test-auth.eeid.ee/hydra-public/.well-known/openid-configuration](https://test-auth.eeid.ee/hydra-public/.well-known/openid-configuration) |
| public signature key | [https://test-auth.eeid.ee/hydra-public/.well-known/jwks.json](https://test-auth.eeid.ee/hydra-public/.well-known/jwks.json)                       |
| authorization        | [https://test-auth.eeid.ee/hydra-public/oauth2/auth](https://test-auth.eeid.ee/hydra-public/oauth2/auth)                                           |
| token                | [https://test-auth.eeid.ee/hydra-public/oauth2/token](https://test-auth.eeid.ee/hydra-public/oauth2/token)                                         |
| userinfo             | [https://test-auth.eeid.ee/hydra-public/userinfo](https://test-auth.eeid.ee/hydra-public/userinfo)                                                 |




### Timeouts


| Timeout            | Value  | Remark                                                                                                                                                                                                                                                       |
| ------------------ | ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| session            | 30 min | eeID server creates a session with the user identified. If the user doesn’t perform any activity on eeID page, the session will expire in 30 minutes. Note: eeID session must be distinguished from the session between the client application and the user. |
| SSL/TLS handshake  | 25 s   | In case of ID-card authentication. The user must enter PIN1 within 25 seconds. After the timeout, the authentication will be terminated for security reasons.                                                                                                |
| Authorization code | 30 s   | The client application must obtain the access token using authorization code within 30 seconds.                                                                                                                                                              |




## Testing

A prerequisite for testing the eeID authentication service is registering a service in test environment. After approving your service, it is possible to test the service immediately, using the credentials generated after approving.

Users for successful authentication:

- Mobile ID phone and id numbers: EE - `68000769` | `60001017869`, LT - `60000666` | `50001018865`
- Smart-ID personal codes: EE - `39901012239`, LV - `050405-10009`, LT - `40504040001`, BE - `04040400287`
- eIDAS country Czech Republic: select `Testovací profily` from the redirection screen and select a test user for authentication



### Mobile ID

The eeID test environment is directed to the Mobiil-ID demo environment. Public test numbers are available for use:

- Test numbers are available [here](https://github.com/SK-EID/MID/wiki/Test-number-for-automated-testing-in-DEMO). Apply only Estonian (EE) test numbers and personal identification codes.



### Smart ID

The eeID test environment is directed to the Smart-ID demo environment. There are two options for use:

- Install the Smart-ID demo application on your device and register a [demo account](https://github.com/SK-EID/smart-id-documentation/wiki/Smart-ID-demo#getting-started).
- Use [test users](https://github.com/SK-EID/smart-id-documentation/wiki/Environment-technical-parameters#test-accounts-for-automated-testing).



## Run in Postman

![Run In Postman](https://run.pstmn.io/button.svg)

## Code examples



### OpenID Connect Client with Spring Security

One of the key features of Spring Security 5 was the native support for OAuth2 and OIDC.
Making use of the OIDC configuration information (OIDC metadata), integrating with
the eeID Server gets super easy. This tutorial shows how to use a registered service to login via eeID and access the user details within an ID-token.

**Prerequisites**

You should be familiar with Java, Spring Boot, and Spring Security.
Optionally, you should know how to use IntelliJ IDEA, but you can use any IDE of your choice.
Make sure you [configure an authentication service](#getting-started) in the [eeID manager](https://eeid.ee) before getting started.

**Setting up the project**

1. Visit [start.spring.io](https://start.spring.io/) to create a new Spring Boot project
2. Select Maven as your build tool and Java as your language
3. Change the group to something meaningful and name your project
4. Choose JDK 17 (or the latest available)
5. Search for and add the following dependencies: Spring Security, OAuth2 Client, Spring Reactive Web, Thymeleaf

![Spring Initializr](images/spring_initializr.png)
6. Generate the application. Spring Initializr creates an archive with a bootstrap application that includes the selected dependencies. Download and extract the archive, and import the project in an IDE of your choice

**Add a Starting Site**

Provide a starting site that is publicly available. Create the file `src/main/resources/templates/index.html`.
Add a link to the protected resource `/secured`.

```html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Spring Boot eeID Demo</title>
</head>

<body>
<h1>Welcome</h1>
<p><a href="/secured">Secured content</a></p>
</body>
</html>
```

**Add a Controller**

When the user logs in show the username. For that create a controller that handles
requests for the endpoint `/` and `/secured`. Create the file `src/main/java/com/example/demo/UserController.java`:

```java
@Controller
public class UserController {
    @GetMapping("/")
    public String index(){
        return "index";
    }

    @GetMapping("/secured")
    public String user(Model model,
                        @AuthenticationPrincipal OidcUser oidcUser) {
        model.addAttribute("userName", oidcUser.getName());
        model.addAttribute("audience", oidcUser.getAudience());
        return "secured";
    }
}
```

  
Create a template called `secured.html` next to `index.html`. Output the attributes for the username and client ID.

```html
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
	<title>Spring Boot eeID Demo - Login</title>
	<meta charset="utf-8" />
</head>
<body>

<h1>Your Login Details</h1>
<div>
	Welcome <span style="font-weight:bold" th:text="${userName}"/>!
	You logged in at the OAuth 2.0 Client <span style="font-weight:bold" th:text="${audience}"/>.
</div>
</body>
</html>
```

  
With these routes in place, we can now set up our security configuration.

**Protect the User Area**

So far there are two unprotected endpoints: `/` and `/secured`.
Create another class, that enforces OAuth for certain paths. Create the file `src/main/java/com/example/demo/OAuth2SecurityConfig.java` with the following content:

```java
@Configuration
@EnableWebFluxSecurity
public class OAuth2SecurityConfig {

	@Bean
	public SecurityWebFilterChain filterChain(ServerHttpSecurity http) throws Exception {
		http
			.authorizeExchange(authorize -> authorize
				.pathMatchers("/", "/error").permitAll()
				.anyExchange().authenticated()
			)
			.oauth2Login(oauth2 -> oauth2
				.authenticationMatcher(new PathPatternParserServerWebExchangeMatcher("/login/oauth2/callback/{registrationId}"))
			);
		return http.build();
	}
}
```

  
This enables and configures Spring Web Security. The endpoints `/` and `/error` are public. Any other requests must be authenticated using OAuth. Spring Security creates a default login page at `/login` that lists all the login options.

**Configure the OAuth Client**

Define the following client in `src/main/resources/application.yml`:

```yml
spring:
  main:
    allow-bean-definition-overriding: true
  application:
    name: demo
  security:
    oauth2:
      client:
        registration:
          eeid:
            client-name: Login with the eeID
            client-id: <your-eeid-client-id>
            client-secret: <your-eeid-secret>
            authorization-grant-type: authorization_code
            redirect-uri: "{baseUrl}/login/oauth2/callback/{registrationId}"
            scope: openid
        provider:
          eeid:
            issuer-uri: https://test-auth.eeid.ee/hydra-public
```

  
This triggers Spring Boot to register a client. The client registration gets the id `eeid` which is part of the (default) `redirect-uri`. The remaining properties, `client-id`, `client-secret` and `scope` have been defined when configuring the client in the [eeID manager](https://eeid.ee) (see [Getting Started](#getting-started)). Make sure you configured correct callback url which is in our case must be `http://localhost:8080/login/oauth2/callback/eeid`. You can choose any descriptive `client-name`. This is the string that is used in the default login page setup at `/login`.   
Spring Boot Security loads all the necessary OpenID configuration from the metadata at [https://test-auth.eeid.ee/hydra-public/.well-known/openid-configuration](https://test-auth.eeid.ee/hydra-public/.well-known/openid-configuration) and ensures that the user-agent gets redirected to the right endpoints for authentication.

**Run the Demo Application**

Start the demo application with `mvn spring-boot:run`. Navigate to `http://localhost:8080` to access the index site.
Click on the link to access `http://localhost:8080/secured` that triggers a login.

![Login Screen](images/login_screen.png)
  

After successful login the page shows details retrieved from the ID token.

![Login Details](images/login_details.png)
  

You can also navigate to `http://localhost:8080/login` to directly access the default login page created by Spring Security.

For further examples and help regarding OAuth2 and Spring Security for a reactive web application visit [Spring Security Reference Documentation](https://docs.spring.io/spring-security/reference/reactive/oauth2/login/index.html).

### PHP OpenID Connect example

Make sure you [configure am authentication service](#getting-started) in the [eeID manager](https://eeid.ee) before getting started.
  

This example uses the jumbojett basic OpenID Connect client and phpdotenv installed using composer and running on Docker container.

- jumbojett: [https://github.com/jumbojett/OpenID-Connect-PHP](https://github.com/jumbojett/OpenID-Connect-PHP)
- phpdotenv: [https://github.com/vlucas/phpdotenv](https://github.com/vlucas/phpdotenv)
- composer: [https://getcomposer.org/](https://getcomposer.org/)

It takes users to an attributes page after login and display the claims/values that have been passed.
In the real world you would read the claims and feed them into your authorisation/user-session management process.

**Instructions**

1. Start by creating a new Dockerfile. This file will be used to build an image for your container. In the Dockerfile, include the following lines::

```dockerfile
FROM php:7.4-apache
RUN echo "ServerName localhost" >> /etc/apache2/apache2.conf
RUN apt-get update && apt-get install -y \
    zip \
    unzip
RUN curl -sS https://getcomposer.org/installer | php -- --install-dir=/usr/local/bin --filename=composer
```

  
This will use the `php:7.4-apache` image as the base for your container and install the necessary dependencies for Composer (zip and unzip). It will then use curl to download the Composer installer and run it to install Composer in the `/usr/local/bin` directory.   
  
2. Create docker-compose.yml file in your project folder:

```yml
version: '3.1'

services:
  app:
    build:
      context: .
    ports:
      - "8082:80"
    volumes:
      - .:/var/www/html
    environment:
      - APACHE_DOCUMENT_ROOT=/var/www/html
```

  
3. Create composer.json

```json
{
    "require": {
        "jumbojett/openid-connect-php": "0.8.0",
        "vlucas/phpdotenv": "^5.3"
    }
}
```

  
4. Build the image and run a new container

```shell
dockder-compose up --build
```

  
5. Run composer to read the composer.json file from the current directory, resolve the dependencies and install them into vendor:

```shell
docker-compose run --rm app composer install
```

  
6. Create a php page to handle the login, e.g. `index.php`. This one creates a session attribute of an array of the returned claims and then passes the user to an `attributes.php` page where they can be displayed.

```php
<?php

require 'vendor/autoload.php';

use Jumbojett\OpenIDConnectClient;

$dotenv = \Dotenv\Dotenv::createUnsafeImmutable(__DIR__);
$dotenv->load();

$issuer = getenv('ISSUER');
$cid = getenv('OAUTH_CLIENT_ID');
$secret = getenv('OAUTH_CLIENT_SECRET');
$redirectUrl = getenv('CLIENT_REDIRECT_URI');
$scope = getenv('SCOPE');

$oidc = new OpenIDConnectClient($issuer, $cid, $secret);
$oidc->setRedirectURL($redirectUrl);
$oidc->addScope($scope);
$oidc->addAuthParam(['ui_locales' => 'en']);

$oidc->authenticate();

$profile = $oidc->getVerifiedClaims('profile_attributes');

foreach($profile as $key=>$value) {
    if(is_array($value)){
            $v = implode(', ', $value);
    }else{
            $v = $value;
    }
    $session[$key] = $v;
}


session_start();
$_SESSION['attributes'] = $session;

header("Location: ./attributes.php");

?>
```

  
7. Create `.env` file with your OAuth client configuration parameters

```conf
ISSUER="https://test-auth.eeid.ee/hydra-public"
OAUTH_CLIENT_ID="<your-eeid-client-id>"
OAUTH_CLIENT_SECRET="<your-eeid-secret>"
CLIENT_REDIRECT_URI="http://localhost:8082/index.php"
AUTHORIZATION_SERVER_AUTHORIZE_URL="https://test-auth.eeid.ee/hydra-public/oauth2/auth"
AUTHORIZATION_SERVER_ACCESS_TOKEN_URL="https://test-auth.eeid.ee/hydra-public/oauth2/token"
SCOPE="openid"
```

  
Parameters like `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET` and `SCOPE` have been defined after configuring the service in the [eeID manager](https://eeid.ee) (see [Getting Started](#getting-started)).   
8. Add the `attributes.php` page. E.g:

```php
<?php
    session_start();
?>
<!DOCTYPE html>
<html lang="en">

<head>

   <meta charset="utf-8">
   <meta http-equiv="X-UA-Compatible" content="IE=edge">
   <meta name="viewport" content="width=device-width, initial-scale=1">
   <meta name="description" content="">
   <meta name="author" content="">

   <title>OpenID Connect: Released Attributes</title>

</head>

<body>

   <!-- Intro -->
   <div class="banner">
      <div class="container">

         <h3>
            Claims sent back from OpenID Connect
         </h3>
         <br/>
      </div>
   </div>

   <!-- Claims -->
   <div class="content-section-a" id="openAthensClaims">
      <div class="container">
         <div class="row">

               <table class="table" style="width:80%;" border = "1">
                 <?php foreach ($_SESSION['attributes'] as $key=>$value): ?>
                      <tr>
                          <td data-toggle="tooltip" title=<?php echo $key; ?>><?php echo $key; ?></td>
                          <td data-toggle="tooltip" title=<?php echo $value; ?>><?php echo $value; ?></td>
                      </tr>
                 <?php endforeach; ?>

               </table>
         </div>
      </div>
   </div>
</body>

</html>
```

  
9. Go to `http://localhost:8082/index.php` in a browser. You will be sent to an eeID sign-in page. After signing in you will be sent back and then on the attributes page.

![Claims](images/claims.png)

### Rails on Rails with OmniAuth::OpenIDConnect

In this example, we will make use of [OmniAuth::OpenIDConnect](https://github.com/omniauth/omniauth_openid_connect) gem, which contains the OpenID Connect (OIDC) strategy for OmniAuth library that standardizes multi-provider authentication for web applications.

**Getting Started**

Start by generating your Rails application with Bootstrap using ESBuild to build both the JavaScript and CSS files. From the terminal, run the command to do so:

```shell
rails new eeid_demo -T -j esbuild --css bootstrap
```

  
Create a partial named `_navigation.html.erb` to hold your navigation code. The partial should be located in the `app/views/layouts` directory. Enter the code below into an IDE. It uses Bootstrap to create a navigation bar for your application.

```erb
<nav class="navbar navbar-expand-lg bg-body-tertiary">
  <div class="container-fluid">
    <a class="navbar-brand" href="#">eeID Demo</a>
    <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav" aria-controls="navbarNav" aria-expanded="false" aria-label="Toggle navigation">
      <span class="navbar-toggler-icon"></span>
    </button>
    <div class="collapse navbar-collapse" id="navbarNav">
      <ul class="navbar-nav">
        <li class="nav-item">
          <%= link_to 'Home', root_path, class: 'nav-link active' %>
        </li>
      </ul>
    </div>
  </div>
</nav>
```

  
For the navigation to be used, we need to render it in the application layout. Change application layout to look like this:

```erb
<!DOCTYPE html>
<html>
  <head>
    <title>eeID Demo</title>
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <%= csrf_meta_tags %>
    <%= csp_meta_tag %>

    <%= stylesheet_link_tag "application", "data-turbo-track": "reload" %>
    <%= javascript_include_tag "application", "data-turbo-track": "reload", defer: true %>
  </head>

  <body>
    <%= render "layouts/navigation" %>
    <% flash.each do |key, value| %>
      <div class="<%= flash_class(key) %>">
        <%= value %>
      </div>
    <% end %>
    <div class="container-fluid">
      <%= yield %>
    </div>
  </body>
</html>
```

  
In order to display flash messages with the Bootstrap alert styles, extend `application_helper.rb` with the following method:

```ruby
def flash_class(level)
  flash_classes = {
    notice: 'alert alert-info',
    success: 'alert alert-success',
    error: 'alert alert-error',
    alert: 'alert alert-error'
  }

  flash_classes[level.to_sym]
end
```

  
Generate a `PagesController` with an index action by entering the command below into your terminal.

```shell
rails generate controller Pages index
```

  
In the index view generated, edit it to look like this:

```erb
<div class="jumbotron">
  <h1>Welcome to eeID Demo!</h1>
</div>
```

  
Open routes file to add our `root_path`:

```shell
# config/routes.rb

Rails.application.routes.draw do
  root to: 'pages#index'
end
```

  
**Setting Up OmniAuth Openid Connect**

We need to create a new eeID authenitcation service application. Go to [eeID manager](https://eeid.ee) to create one. Enter all the necessary details:

![Demo Service](images/demo_service.png)

For the callback URL, enter your website's address plus `auth/eeid/callback`. If you happen to be on a local machine, your callback URL should be this: `http://127.0.0.1:3000/auth/eeid/callback`

After submitting you will be redirected to the service information page. Copy the `Client ID` and `Client Secret` and paste them in a safe place — we will make use of them shortly.
The callback URL is the URL where a user will be redirected to inside the app after successful authentication and approved authorization (the request will also contain the user’s token). All OmniAuth strategies expect the callback URL to equal `/auth/:provider/callback`. `:provider` takes the name of the strategy. In our case, the strategy will be `eeid` as you will list in the initializer.

Open up Gemfile to add the necessary gems:

```ruby
# Gemfile
...
gem 'omniauth', '>=2.0.0'
gem 'omniauth_openid_connect'
gem 'omniauth-rails_csrf_protection'
```

  
Now create an initializer for OmniAuth in your config/initializers directory. This will hold the configuration for OmniAuth:

```ruby
# config/initializers/omniauth.rb

# Block GET requests to avoid exposing self to CVE-2015-9284
OmniAuth.config.allowed_request_methods = [:post]

Rails.application.config.middleware.use OmniAuth::Builder do
  provider :openid_connect, {
    name: :eeid,
    scope: ENV['SCOPES'].split(','),
    state: SecureRandom.hex(10),
    client_signing_alg: :RS256,
    send_scope_to_token_endpoint: false,
    send_nonce: true,
    issuer: ENV['ISSUER'],
    discovery: true,

    client_options: {
      identifier: ENV['IDENTIFIER'],
      secret: ENV['SECRET'],
      redirect_uri: ENV['REDIRECT_URL'],
    },
  }
end
```

  
We need to keep all the necesary private data safe as we do not want to push them to a public repository when we commit our code. We will make use of a [special gem](https://github.com/bkeepers/dotenv) for this. Open Gemfile again and add the gem below. Add it to Gemfile like so:

```ruby
# Gemfile
...
group :development, :test do
  ...
  gem 'dotenv-rails'
...
```

  
To install the gems, run:

```shell
bundle install
```

  
In the home directory create a file called `.env`.

```ruby
# .env

ISSUER="https://test-auth.eeid.ee/hydra-public"
IDENTIFIER="<your-eeid-client-id>"
SECRET="<your-eeid-secret>"
REDIRECT_URL="http://localhost:3000/auth/eeid/callback"
SCOPES="openid"
```

  
Open `.gitignore` and add the file we just created.

```ruby
# .gitignore
...
# Ignore .env used for storing id and secret
.env
```

  
Time to work on our routes. Open up the routes file and add the route below:

```ruby
# config/routes.rb

Rails.application.routes.draw do
  ...
  get '/auth/:provider/callback', to: 'sessions#create'
  ...
end
```

  
We need to add the link for eeID sign-in to navigation and to show this link only when the user is not signed in. Open navigation file and change it to look like this:

```erb
<nav class="navbar navbar-expand-lg bg-body-tertiary">
  <div class="container-fluid">
    <a class="navbar-brand" href="#">eeID Demo</a>
    <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav" aria-controls="navbarNav" aria-expanded="false" aria-label="Toggle navigation">
      <span class="navbar-toggler-icon"></span>
    </button>
    <div class="collapse navbar-collapse" id="navbarNav">
      <ul class="navbar-nav">
        <li class="nav-item">
          <%= link_to 'Home', root_path, class: 'nav-link active' %>
        </li>
        <% if current_user %>
          <li class="nav-item nav-link">Signed in as <%= current_user.first_name %></li>
        <% else %>
          <li class="nav-item"><%= button_to 'Sign in with eeID', '/auth/eeid', class: 'nav-link', data: { turbo: false } %></li>
        <% end %>
      </ul>
    </div>
  </div>
</nav>
```

  
**Creating Sessions**

We'll need a session controller to handle the logging in of users. Create a file for that in controllers directory. The `create` action helps create a session for users so they can be logged into your application. Without this, users have no means of logging in.

```ruby
# app/controllers/sessions_controller.rb

class SessionsController < ApplicationController
  def create
    @user = User.find_or_create_from_auth_hash(auth_hash)
    session[:user_id] = @user.id
    flash[:success] = 'Sucessfully logged in!'
    redirect_to root_path
  end

  protected

  def auth_hash
    request.env['omniauth.auth']
  end
end
```

  
We'll need a `current_user` method at this point. This will help us check if a user is logged in or out. Open `app/controllers/application_controller.rb` and add the following:

```ruby
# app/controllers/application_controller.rb

class ApplicationController < ActionController::Base
  ...
  def current_user
    @current_user ||= User.find(session[:user_id]) if session[:user_id]
  end

  helper_method :current_user
  ...
end
```

  
**User Model**

Now generate a model for Users. Run this command to do so:

```shell
rails generate model User provider:string uid:string first_name:string last_name:string token:string
```

  
That should generate a migration file that looks like this:

```ruby
class CreateUsers < ActiveRecord::Migration[7.0]
  def change
    create_table :users do |t|
      t.string :provider
      t.string :uid
      t.string :first_name
      t.string :last_name
      t.string :token

      t.timestamps
    end
  end
end
```

  
Now migrate database by running:

```shell
rake db:migrate
```

  
Open up User model and make it look like this:

```ruby
# app/models/user.rb

class User < ApplicationRecord
  def self.find_or_create_from_auth_hash(auth_hash)
    user = where(provider: auth_hash.provider, uid: auth_hash.uid).first_or_create
    user.update(
      first_name: auth_hash.info.first_name,
      last_name: auth_hash.info.last_name,
      token: auth_hash.credentials.token,
    )
    user
  end
end
```

  
The code above stores some information belonging to the user. This includes the `first_name`, `last_name` and `token` of the user.

**Deleting Sessions**

In our application, we want to provide users the ability to log out. We will need a `destroy` action in `SessionsController` for this to work. Then a link will be added to navigation.

Add the `destroy` action to `SessionsController`:

```ruby
# app/controllers/sessions_controller.rb

class SessionsController < ApplicationController  
  ...
  def destroy
    if current_user
      session.delete(:user_id)
      flash[:success] = "Sucessfully logged out!"
    end
    redirect_to root_path
  end
  ...
end
```

  
Then add this link for logging out to navigation, so our navigation looks like this:

```erb
<nav class="navbar navbar-expand-lg bg-body-tertiary">
  <div class="container-fluid">
    <a class="navbar-brand" href="#">eeID Demo</a>
    <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav" aria-controls="navbarNav" aria-expanded="false" aria-label="Toggle navigation">
      <span class="navbar-toggler-icon"></span>
    </button>
    <div class="collapse navbar-collapse" id="navbarNav">
      <ul class="navbar-nav">
        <li class="nav-item">
          <%= link_to 'Home', root_path, class: 'nav-link active' %>
        </li>
        <% if current_user %>
          <li class="nav-item nav-link">Signed in as <%= current_user.first_name %></li>
          <li class="nav-item"><%= button_to 'Log Out', logout_path, method: :delete, class: 'nav-link', data: { turbo: false } %></li>
        <% else %>
          <li class="nav-item"><%= button_to 'Sign in with eeID', '/auth/eeid', class: 'nav-link', data: { turbo: false } %></li>
        <% end %>
      </ul>
    </div>
  </div>
</nav>
```

  
Open up `config/routes.rb` to update our routes with the action we just created.

```ruby
Rails.application.routes.draw do
  ...
  delete '/logout', to: 'sessions#destroy'
  ...
end
```

  
Start up rails server and point browser to [http://localhost:3000](http://localhost:3000).

```shell
bin/dev
```



# Embedded sign-in

The embedded sign-in form (the *eeID widget*) runs the authentication inside an iframe on your
own page, instead of redirecting the user to eeID and back. The user never leaves your site.

Everything else stays the same: the same service, the same client credentials, the same scopes
and the same ID token. Only the beginning of the flow differs — instead of sending the browser
to the [authentication request](#authentication-request) URL, your backend asks eeID for a
session and your page frames it.

**The authorization code never reaches the browser.** Your backend creates the session with your
client credentials, the widget hands your page a single-use `result_token`, and your backend
exchanges that token for the code. A user with developer tools open sees nothing they can replay.

A complete, runnable integration in PHP is published at
[github.com/internetee/eeid_php_embedded_demo](https://github.com/internetee/eeid_php_embedded_demo).

## Should you use it?

Use the embedded form when you want the sign-in to feel part of your own page, and you have a
backend that can hold a client secret.

Keep the classic [redirect flow](#eeid-authentication) when your client is public (a single-page
app or a mobile application using [PKCE](#pkce-proof-key-for-code-exchange)), or when you cannot
run the two server-side calls the embedded form requires. The embedded form is **not** available
to public clients: creating a session requires your client secret.

Both flows can be enabled on the same service at the same time.

## Requirements

- A registered and approved `Authentication` service — see [Creating a new service](#creating-a-new-service)
- Its `Client ID` and `Secret`, used from your backend only
- **Embedded mode enabled** on the service, with your page's origin allowlisted (below)



## Enabling embedded mode

In [eeID manager](https://eeid.ee), open your service and edit it:

1. Tick **Enable embedded widget**.
2. In **Embedded widget allowed origins**, add every origin that will frame the widget, one per
  line — for example `https://www.example.com`.
3. Save.

Only the listed origins may frame the widget or receive its messages. A page served from any
other origin is refused by the browser, and session creation is rejected.

An origin is a scheme, a host and an optional port — nothing else:

- `https://www.example.com` — correct
- `https://www.example.com:8443` — correct
- `https://www.example.com/signin` — rejected, a path is not part of an origin
- `https://*.example.com` — rejected, wildcards cannot be used to address a browser window

`http://` is accepted only for local development origins such as `http://localhost:8081`.

Origins are compared exactly. `https://example.com` and `https://www.example.com` are different origins, and so are `http://localhost:8081` and `http://127.0.0.1:8081`.

## How it works

Four steps. Two of them are server-to-server calls from your backend, one is the widget in your
page, and the last is the ordinary OAuth2 token request you already make today.

1. Your backend calls `POST /api/embedded/sessions` with your client credentials and receives
  a `session_token`.
2. Your page loads the widget script and renders `<eeid-widget>` with that token. The user picks
  a method and authenticates inside the iframe.
3. The widget tells your page it succeeded, handing over a single-use `result_token`.
4. Your backend calls `POST /api/embedded/sessions/{result_token}/redeem` to obtain the
  OAuth2 `code`, then exchanges it at the [identity token request](#identity-token-request) exactly as in
   the redirect flow.

The browser never talks to the OAuth2 server: eeID performs the authorization request and the
login/consent steps server-side. That is what allows the flow to work when third-party cookies
are blocked.

## Creating a session

> Create a session

```shell
curl -X POST https://auth.eeid.ee/api/embedded/sessions \
  -u "$EEID_CLIENT_ID:$EEID_CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{
        "redirect_uri": "https://www.example.com/auth/callback",
        "scope": "openid",
        "state": "f3b2c3e7f4cf0bed3a783ed6ece617e3",
        "nonce": "9a1f4b0c2d8e6f37",
        "locale": "en",
        "return_url": "https://www.example.com/signin"
      }'
```

> Response

```json
{
  "session_token": "gW7s8x1Qm2...",
  "expires_in": 600,
  "allowed_methods": null,
  "locales": ["en", "et", "ru"]
}
```

URL: `POST https://auth.eeid.ee/api/embedded/sessions`

Authentication: HTTP Basic, with your `Client ID` as the user name and your `Secret` as the
password. **This call must be made from your backend.** Never expose the secret to a browser.

Required parameters:

- `redirect_uri` - one of the redirection URLs registered on the service. The browser is not sent
there in the embedded flow, but a real authorization request is started with it and the same
value is presented again at the token request, so it must match exactly.

Optional parameters:

- `scope` - authentication scope, defaults to `openid`. Must correspond to the scope selected for
the service. See [Authentication scope](#authentication-scope)
- `state` - security code against false request attacks. It is returned to you by the redeem call,
where you verify it. See [Protection](#protection)
- `nonce` - unique parameter which helps to prevent replay attacks. Verify it in the ID token
- `locale` - user interface language: `et`, `en` or `ru`. `ui_locales` is accepted as an alias
- `return_url` - the page hosting the widget. Required for the authentication methods that must
leave the iframe — see [Methods that leave the frame](#methods-that-leave-the-frame). Its origin
must be on the service's allowlist
- `theme` - a JSON object styling the widget, see [Theming](#theming)

Response fields:

- `session_token` - the opaque token the widget is mounted with. It is not a credential of yours
and is safe to render into the page: it works only from an allowlisted origin
- `expires_in` - seconds the session remains valid (600 by default). Create a session when the
user is about to sign in, not on every page render
- `allowed_methods` - the authentication methods the widget will offer, or `null` for all methods
configured on the service
- `locales` - the languages the widget supports



## Embedding the widget

> Load the SDK and mount the widget

```html
<script src="https://auth.eeid.ee/widget/eeid-widget.js"></script>

<eeid-widget
  base-url="https://auth.eeid.ee"
  session-token="gW7s8x1Qm2..."
  height="420px"></eeid-widget>
```

> React to the outcome

```javascript
const widget = document.querySelector("eeid-widget")

widget.addEventListener("eeid:success", async (event) => {
  widget.remove()                       // required, see the note below

  await fetch("/signin", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ result_token: event.detail.resultToken })
  })

  location.reload()
})

widget.addEventListener("eeid:error",  (e) => showError(e.detail.error))
widget.addEventListener("eeid:cancel", ()  => showChooserAgain())
```

The SDK is served by eeID itself — there is nothing to install and no build step. It defines one
custom element that frames the sign-in form, delegates the browser permissions the framed methods
need, tracks the iframe height, and re-emits the widget's messages as ordinary DOM events.

Attributes of `<eeid-widget>`:

- `base-url` (required) - `https://auth.eeid.ee`, or `https://test-auth.eeid.ee` for a service in
the `Test` environment
- `session-token` (required) - the token from the create call
- `height` - initial height, for example `420px`. The widget resizes itself afterwards
- `theme` - a JSON theme, applied without creating a new session. Changes to it after the widget
is mounted are applied too, see [Light and dark mode](#light-and-dark-mode)
- `title` - accessible title of the iframe

Method:

- `setTheme(partial)` - merges and applies a theme at runtime, for example when your page switches
to dark mode, see [Light and dark mode](#light-and-dark-mode)

Events, dispatched on the element with their data in `detail`:

- `eeid:ready` - the form is loaded
- `eeid:resize` - the content height changed; the SDK has already applied it
- `eeid:success` - authentication finished. `detail.resultToken` is the single-use token to redeem,
`detail.state` is the `state` you supplied
- `eeid:error` - authentication failed. `detail.error` and `detail.errorDescription` carry the
OAuth2 error
- `eeid:cancel` - the user cancelled
- `eeid:expand` / `eeid:collapse` - a method asked for the whole viewport (identity verification
does this). The SDK handles it; listen only if your own layout needs to react

On `eeid:success` you must remove or hide the iframe yourself. The widget hands over the result token and then deliberately stops — it never navigates your page, because that decision is yours. If you leave it mounted it keeps showing "Signing you in…", and a completed sign-in looks like it hung.

## Redeeming the result

> Redeem the result token, then exchange the code

```shell
curl -X POST https://auth.eeid.ee/api/embedded/sessions/$RESULT_TOKEN/redeem \
  -u "$EEID_CLIENT_ID:$EEID_CLIENT_SECRET"
```

> Response

```json
{
  "code": "71ed5797c3d957817d31",
  "state": "f3b2c3e7f4cf0bed3a783ed6ece617e3"
}
```

URL: `POST https://auth.eeid.ee/api/embedded/sessions/{result_token}/redeem`

Authenticated with the same client credentials as the create call, and made from your backend.

The result token is **single-use and bound to your client**: the first valid call returns the code
and destroys the session. A replay, an expired token, or a token belonging to another client is
answered with `410 Gone` and nothing else — an attacker who intercepts a result token cannot learn
whether it ever existed.

Verify that the returned `state` matches the one you sent, then exchange the `code` with an
[identity token request](#identity-token-request), using the same `redirect_uri` you used when creating the session.
From that point the flow is identical to the redirect flow, including verification of the ID
token and its `nonce`.

## Methods that leave the frame

Smart-ID+ and the cross-border methods (eIDAS, eParaksts, Freja, MojeID) cannot complete inside an
iframe: a mobile app link is only honoured from a top-level navigation, and a foreign identity
provider refuses to be framed. For those methods the widget takes over the whole window and then
returns to your page.

That is what `return_url` is for. Pass the URL of the page hosting the widget when you create the
session. When the user comes back, that URL carries a query parameter:

> Resuming after a method that left the frame

```php
<?php
$sessionToken = $_GET['eeid_session_token'] ?? null;

if ($sessionToken === null) {
    $sessionToken = create_session()['session_token'];
}
// mount <eeid-widget> with $sessionToken as usual
```

Mount the widget with that token and the flow finishes normally through `eeid:success`. Strip the
parameter from the address bar as you consume it — it is single-use, so a reload would otherwise
try to resume a session that is already spent.

If you omit `return_url`, those methods fall back to a plain top-level redirect to your
`redirect_uri?code=…`, exactly like the classic redirect flow.

## Theming

> A theme covering most needs

```json
{
  "preset": "light",
  "colorScheme": "system",
  "color": { "primary": "#0B5FFF", "onPrimary": "#FFFFFF" },
  "colorDark": { "primary": "#4D8DFF" },
  "typography": { "fontFamily": "\"Inter\", system-ui, sans-serif" },
  "shape": { "radiusButton": 8 },
  "components": {
    "methodList": { "rowBackground": "#EEF4FF", "rowHoverBackground": "#DCE8FF" }
  }
}
```

The widget is styled with a JSON theme, supplied either as the `theme` parameter when creating the
session, as the `theme` attribute on the element, or at runtime with `setTheme()` — for example
when your page switches to dark mode. Every key is optional: an empty theme gives eeID's own look,
which matches the classic redirect flow.

Themes are layered, later layers winning key by key: the `preset`, then the theme of the session,
then whatever you set at runtime. You only send what you want to change.

Note that the first screen the user sees — the list of authentication methods — takes its colours
from `components.methodList`, not from `color.primary`, which paints buttons. Changing only the
primary colour therefore looks like nothing happened until a method is selected.

### Theme keys


| Key           | Values                                                | Purpose                                                                                    |
| ------------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `preset`      | `light`, `dark`, `system`, `minimal`, `high-contrast` | A starting point that the rest of the theme is layered over                                |
| `colorScheme` | `light` (default), `dark`, `system`                   | Light or dark form; `system` follows the user's operating system                           |
| `density`     | `comfortable` (default), `compact`                    | Overall spacing and control heights                                                        |
| `color`       | object                                                | Colours, see [Colours](#colours)                                                           |
| `colorDark`   | object                                                | The same keys as `color`, used when the form is dark                                       |
| `typography`  | object                                                | Fonts, see [Typography, shape and spacing](#typography-shape-and-spacing)                  |
| `shape`       | object                                                | Corner radii, borders and shadows                                                          |
| `spacing`     | object                                                | Gaps and padding                                                                           |
| `components`  | object                                                | Buttons, inputs, the method list, QR code and spinner, see [Components](#components)       |
| `layout`      | object                                                | Size and resizing of the form, see [Layout and own stylesheet](#layout-and-own-stylesheet) |
| `advanced`    | object                                                | `themeCssUrl`, see [Layout and own stylesheet](#layout-and-own-stylesheet)                 |


Presets:

- `light` and `system` - eeID's default look, with the matching `colorScheme`
- `dark` - forces the dark form
- `minimal` - square corners, no shadows, outlined buttons
- `high-contrast` - black on white with thicker borders, for accessibility-focused services

Rules for values:

- A size given as a bare number is in pixels: `"radiusButton": 8` is `8px`. A string is used as
CSS as it is, so `"1rem"`, `"50%"` or `"calc(…)"` also work
- Colours are any CSS colour: `#0B5FFF`, `rgb(…)`, `rgba(…)`, `transparent`
- A theme cannot inject CSS of its own: a value containing `url(…)`, `expression(…)`,
`javascript:` or `<script` is rejected with `422`, and a value containing `;`, `{`, `}`, `<`, `>`
or a comment is left out
- An unknown top-level key, or an invalid `preset`, `colorScheme` or `density`, is rejected with
`422` when the session is created. An unknown key **inside** a group, for example a misspelt
`color.primry`, is ignored without an error — check the result in the browser

The keys `branding`, `methods`, `consent`, `prefill`, `locale`, `messages` and `version` are reserved: a theme containing them is accepted, but they have no effect yet. Choose the language with the `locale` parameter of the create call, not in the theme.

### Colours


| `color` key     | Default (light)         | Default (dark)       | Used for                                  |
| --------------- | ----------------------- | -------------------- | ----------------------------------------- |
| `primary`       | `#118bcd`               | same                 | Main buttons, selected states             |
| `primaryHover`  | `#1175cd`               | same                 | Main button on hover                      |
| `primaryActive` | `#1175cd`               | same                 | Main button when pressed                  |
| `onPrimary`     | `#ffffff`               | same                 | Text on main buttons                      |
| `secondary`     | `#ffffff`               | `#262626`            | Secondary buttons, for example Cancel     |
| `onSecondary`   | `#6b7280`               | `#d1d5db`            | Text on secondary buttons and method rows |
| `background`    | `transparent`           | `#171717`            | Background of the whole form              |
| `surface`       | `#ffffff`               | `#171717`            | Cards and panels inside the form          |
| `surfaceHover`  | `#f3f4f6`               | `#404040`            | Cards and panels on hover                 |
| `border`        | `#d1d5db`               | `#404040`            | Borders and dividers                      |
| `text`          | `#111827`               | `#d1d5db`            | Body text                                 |
| `textMuted`     | `#6b7280`               | `#9ca3af`            | Hints and secondary text                  |
| `link`          | `#118bcd`               | same                 | Links                                     |
| `linkHover`     | `#1198cd`               | same                 | Links on hover                            |
| `error`         | `#dc2626`               | same                 | Error messages                            |
| `onError`       | `#ffffff`               | same                 | Text on error backgrounds                 |
| `success`       | `#16a34a`               | same                 | Success messages                          |
| `warning`       | `#d97706`               | same                 | Warnings                                  |
| `info`          | `#2563eb`               | same                 | Informational messages                    |
| `focusRing`     | `#1198cd`               | same                 | Keyboard focus outline                    |
| `spinner`       | `#1198cd`               | same                 | Loading spinner                           |
| `overlay`       | `rgba(17, 24, 39, 0.5)` | `rgba(0, 0, 0, 0.6)` | Backdrop behind dialogs                   |


`color` applies to the light form. When the form is dark — `colorScheme: "dark"`, or `system` on a
device in dark mode — eeID's dark defaults apply instead, and `colorDark` overrides those. So a
theme that sets only `color.primary` keeps eeID's dark palette in dark mode; set
`colorDark.primary` too if your brand colour needs a lighter shade there.

### Typography, shape and spacing


| Key                            | Default              | Used for                                                                                                               |
| ------------------------------ | -------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `typography.fontFamily`        | system font stack    | All text. The font must already be available on the page inside the widget, for example through `advanced.themeCssUrl` |
| `typography.fontSizeBase`      | `1rem`               | Base text size                                                                                                         |
| `typography.fontWeightNormal`  | `400`                | Body text weight                                                                                                       |
| `typography.fontWeightMedium`  | `500`                | Medium weight, used by buttons                                                                                         |
| `typography.fontWeightBold`    | `700`                | Bold text                                                                                                              |
| `typography.lineHeight`        | `1.5`                | Line height                                                                                                            |
| `typography.letterSpacing`     | `normal`             | Letter spacing                                                                                                         |
| `typography.headingFontFamily` | same as `fontFamily` | Headings                                                                                                               |
| `typography.headingFontWeight` | `500`                | Heading weight                                                                                                         |
| `typography.headingSize`       | `1.125rem`           | Heading size                                                                                                           |
| `shape.radius`                 | `6px`                | General corner radius                                                                                                  |
| `shape.radiusButton`           | `6px`                | Button corners                                                                                                         |
| `shape.radiusInput`            | `6px`                | Input corners                                                                                                          |
| `shape.radiusCard`             | `12px`               | Card corners                                                                                                           |
| `shape.borderWidth`            | `1px`                | Border width                                                                                                           |
| `shape.shadow`                 | subtle               | Shadow of cards and controls; `none` removes it                                                                        |
| `shape.shadowFocus`            | blue glow            | Shadow around a focused control                                                                                        |
| `spacing.unit`                 | `4px`                | Base unit the other spacings derive from                                                                               |
| `spacing.sectionGap`           | 4 units              | Space between sections                                                                                                 |
| `spacing.controlGap`           | 2 units              | Space between controls                                                                                                 |
| `spacing.contentPadding`       | 4 units              | Padding around the whole form                                                                                          |


`density: "compact"` sets `spacing.unit` to `3px`, button and input heights to `38px` and method
rows to `40px`. Values you set yourself take precedence over the density.

### Components


| Key                                        | Default                     | Used for                                        |
| ------------------------------------------ | --------------------------- | ----------------------------------------------- |
| `components.button.variant`                | `fill`                      | Main button style: `fill`, `outline` or `ghost` |
| `components.button.height`                 | `40px`                      | Button height                                   |
| `components.button.paddingX`               | `16px`                      | Horizontal button padding                       |
| `components.button.fontWeight`             | `500`                       | Button text weight                              |
| `components.button.textTransform`          | `none`                      | For example `uppercase`                         |
| `components.input.height`                  | `40px`                      | Input height                                    |
| `components.input.paddingX`                | `12px`                      | Horizontal input padding                        |
| `components.input.borderWidth`             | `1px`                       | Input border width                              |
| `components.input.background`              | white (dark: `#262626`)     | Input background                                |
| `components.methodList.layout`             | `list`                      | `list`, or `grid` to show methods as tiles      |
| `components.methodList.columns`            | `1`                         | Number of columns in the `grid` layout          |
| `components.methodList.showIcons`          | `true`                      | `false` hides the method logos                  |
| `components.methodList.rowHeight`          | `44px`                      | Height of a method row                          |
| `components.methodList.rowRadius`          | `6px`                       | Corners of a method row                         |
| `components.methodList.rowBackground`      | `#f9fafb` (dark: `#262626`) | Method row background                           |
| `components.methodList.rowHoverBackground` | `#f3f4f6` (dark: `#404040`) | Method row on hover                             |
| `components.methodList.iconSize`           | `28px`                      | Size of the method logos                        |
| `components.qr.size`                       | `200px`                     | QR code size                                    |
| `components.qr.background`                 | `#ffffff`                   | QR code background                              |
| `components.qr.foreground`                 | `#000000`                   | QR code modules                                 |
| `components.spinner.size`                  | `24px`                      | Loading spinner size                            |
| `components.spinner.color`                 | same as `color.spinner`     | Spinner colour                                  |
| `components.spinner.trackColor`            | same as `color.border`      | Spinner track                                   |


Keep enough contrast between `components.qr.foreground` and `components.qr.background`: a
low-contrast QR code may not scan.

### Layout and own stylesheet


| Key                    | Default | Used for                                                                                  |
| ---------------------- | ------- | ----------------------------------------------------------------------------------------- |
| `layout.width`         | `100%`  | Width of the form inside the iframe                                                       |
| `layout.maxWidth`      | `420px` | Maximum width of the form                                                                 |
| `layout.minHeight`     | `0px`   | Minimum height of the form                                                                |
| `layout.autoResize`    | `true`  | `false` stops the widget from resizing the iframe to its content; set the height yourself |
| `advanced.themeCssUrl` | none    | URL of one extra stylesheet loaded inside the widget                                      |


`advanced.themeCssUrl` is for what the keys above cannot express, such as loading a web font. It
must be served from an origin that is already on the service's allowlist; otherwise it is left out
without an error. Treat it as a last resort: the widget's internal markup is not a stable interface,
and rules written against it may break when the form changes. The keys above are the stable
contract.

### Light and dark mode

> Follow your page's own theme toggle

```javascript
const widget = document.querySelector("eeid-widget")

function onSiteThemeChange(scheme) {      // "light", "dark" or "system"
  widget.setTheme({ colorScheme: scheme })
}
```

> The same through the attribute

```javascript
widget.setAttribute("theme", JSON.stringify({ colorScheme: "dark" }))
```

If your page has its own light/dark toggle, switch the widget along with it at runtime. Do not
create a new session for it: a theme sent with the create call is fixed for that session, so
changing it means starting the sign-in again, while a runtime change restyles the form in place —
even halfway through, for example while a Smart-ID verification code is on screen.

There are two equivalent ways to do it:

- `setTheme({ colorScheme })` - merges into the runtime theme, so other values you set at runtime
are kept
- the `theme` attribute - replaces the runtime theme with the JSON you set. Removing the attribute
clears it; a value that is not valid JSON is ignored and the current theme stays

Either one is layered over the theme the session was created with, so a session theme that sets
your brand colours keeps them when only `colorScheme` changes at runtime.

`colorScheme: "system"` follows the user's operating system setting, including when they switch it
while the widget is open. Choose it when your page has no toggle of its own, or when its toggle
offers a "system" option.

A change made before the widget has finished loading is not lost: the SDK sends it as soon as the
form reports `eeid:ready`.

The [PHP example](https://github.com/internetee/eeid_php_embedded_demo) has a Light / Dark / System
toggle that does exactly this.

## Errors


| Status                     | Meaning                                                                             |
| -------------------------- | ----------------------------------------------------------------------------------- |
| `400 Bad Request`          | A parameter is invalid, for example a `return_url` whose origin is not allowlisted  |
| `401 Unauthorized`         | The client id or secret is wrong, or the service belongs to a different environment |
| `403 Forbidden`            | Embedded mode is not enabled for this client, or no valid origin is allowlisted     |
| `410 Gone`                 | The result token is invalid, already redeemed, or expired                           |
| `422 Unprocessable Entity` | The theme did not validate, or a required parameter is missing                      |
| `429 Too Many Requests`    | Rate limited, see below. `Retry-After` gives the seconds to wait                    |
| `502 Bad Gateway`          | eeID could not reach its authorization server. Retry later                          |


Errors that happen *during* authentication reach your page as an `eeid:error` event rather than as
a status code — the session was created successfully, the authentication itself failed.

## Rate limits

The embedded API is rate limited per client and per source address. The limits are set well above
normal traffic and exist to stop credential guessing: **failed** authentications are counted far
more strictly than ordinary calls, and a successful call clears that count.

If you receive `429 Too Many Requests`, wait the number of seconds given in the `Retry-After`
header before retrying. Repeated `401`s from a misconfigured secret are the usual way to reach it,
so fix the credentials rather than retrying in a loop.

## Test environment

A service in the `Test` environment uses `https://test-auth.eeid.ee` for all three URLs — the
session API, the widget script and the `base-url` attribute — and the matching token endpoint.
Test authentications are free. A service exists in exactly one environment at a time, so use the
host that matches the service your credentials belong to.

## Example application

A complete integration, small enough to read in one sitting, is published at
[github.com/internetee/eeid_php_embedded_demo](https://github.com/internetee/eeid_php_embedded_demo).

It is a single PHP file plus a `<script>` tag, and it runs the whole loop: creating the session
server-side, framing the widget, redeeming the result token, exchanging it for the ID token and
displaying the claims. It also demonstrates theming, locale selection, signing out and signing in
again, and the resume path for the methods that leave the frame.

```shell
git clone https://github.com/internetee/eeid_php_embedded_demo.git
cd eeid_php_embedded_demo
cp .env.example .env      # fill in EEID_CLIENT_ID and EEID_CLIENT_SECRET
docker compose up --build
```

Then open [http://localhost:8081](http://localhost:8081). Remember to add `http://localhost:8081`
to your service's **Embedded widget allowed origins** first, or the browser will refuse to display
the widget.

# eeID Identification

The eeID Identification Service allows organizations to create identification requests and verify user identities based on specific criteria. It is built on a robust framework that ensures security, compliance, and ease of use.

## Key Features

- **Secure Identity Verification**: The service provides a secure method for verifying user identities, ensuring that organizations can trust the information they receive.
- **Claims Comparison and Discovery**: Provide `claims_required` with values to compare the authenticated user against expected data, or use **discovery mode** (supported claim types with empty values) when you do not know the end-user's details upfront. eeID exposes the comparison outcome via `claims_matched`, `mismatched_claims`, and `claims_comparison_errors`. A completed request always includes the authenticated `result`.
- **Multiple Delivery Methods**: Clients can choose how they receive proof of identity documents, including email (default), API pull, or webhook delivery.
- **User-Friendly Interface**: The [eeID manager](https://eeid.ee) offers a no-code solution for clients to create identification requests easily.
- **Real-Time Notifications**: Clients can receive updates on the status of identification requests through webhooks. The completion webhook fires after successful authentication, regardless of whether claims matched.



## Getting Started

To begin using the eeID Identification Service, follow these steps:

1. **Sign Up**: Create an account on the [eeID Manager](https://eeid.ee).
2. **Create a Service**:
  - Navigate to the `Services` section in the eeID Manager.
  - Click on `+ Create New Service`, select `Identification` type and fill in the required details, see [Creating a new service](#creating-a-new-service).
3. **Submit the service for approval**



## Example Workflow

1. **View Identification Requests**:
  - Go to the identification service show page. Click the button **"View Identification Requests"** to see existing requests if any.
2. **Create a New Request**:
  - Click the button **"Create New Request"**. A form will appear prompting you to enter the necessary claims:
  ![New Identification Request](images/new_identification_form.png)
3. **Enter Claims** (comparison or discovery):
  - `claims_required` must contain at least one supported claim type (`sub`, `name`, `birthdate`, or `country`). You can use either **comparison mode** or **discovery mode**:
  - **Comparison mode** — provide at least one claim with a non-empty value. eeID compares these against the authenticated user's identity and records the outcome, but a mismatch does not block completion:
    - **sub**: The unique identifier (subject) for the end-user. The value can be either the national ID number or the document number, and must start with the two-letter country code (e.g., `EE12345678901` or `EEAB1234567`).
    - **name**: The end-user's full name.
    - **birthdate**: The end-user's date of birth, in YYYY-MM-DD format.
    - **country**: The end-user's country, in ISO 3166-1 Alpha-2 format.
  - **Discovery mode** — when you do not know the end-user's details upfront, include one or more supported claim types with empty values (or omit the `value` field). eeID authenticates the user and returns their identity in `result` without comparing against expected values. `claims_matched` is `true` because no values were provided for comparison. Example: `[{"type": "sub", "value": ""}]`.
  - Additionally, enter a **reference**:
  This reference serves as an identifier in the system of the calling service and will be included in the result if present.
  - Enter identification **reason**: 
  Provide a clear explanation of why you are requesting identification. This reason will be displayed to the end-user on the identification form, helping them understand the purpose of the identification request. It is recommended to provide a concise and transparent reason to build trust with the end-user.
4. **Submit the Request**:
  - Once all required data is entered, submit the form to create a new identification request.
  - The system generates a new identification request and provides a unique link for the end-user:
   ![Identification Request](images/identification_request.png)
5. **Send the Link to the End-User**:
  - It is your responsibility to send the generated link to the end-user for verification.
  - You can add a `ui_locales` parameter to the link in order to change the UI language. The supported languages are `ru` (Russian), `et` (Estonian), and `en` (English). For example, to change the UI language to Russian, add `?ui_locales=ru` to the end of the link.
  - You can also add a `country` parameter to preselect the country on the eeID authentication page. Use an ISO 3166-1 alpha-2 country code, for example `EE`, `LV`, `LT`, `SE`. If you need to use both parameters, append them together, for example `?ui_locales=et&country=LV`.
6. **Verification Process**:
  - The end-user follows the link to complete the verification process with eeID.
  - The identification request is marked as **completed** once the end-user successfully authenticates. **Completed means authentication succeeded**, not necessarily that all claims matched. Check `claims_matched` on the request (via the API or eeID manager) to see whether the authenticated data matched your expectations.
  - The end-user sees a success message when authentication succeeds, even if claims did not match.
  - An email will be sent to the identification service contact email. If a secure webhook URL was provided, the service will send a POST request once the proof of identity document is ready. Both the email and webhook are sent for matched and mismatched requests alike.
7. **Handling Aborted and Mismatched Requests**:
  - If the end-user aborts the flow **before** authenticating, the status of the identification request remains **pending**. The end-user can follow the link again to complete authentication at a later time.
  - After the first successful authentication, the identification link **expires** — the end-user cannot use the same link to retry, including to "fix" a claims mismatch.
  - If claims did not match, your service should review the authenticated `result` and proof of identity, then approve, reject, or send a new identification request as your business rules require.
  - The generated link is valid for **7 days** while the request is still pending. If authentication is not completed within this time frame, the identification request will expire.



## Claims comparison and business match

eeID separates **authentication** (did the user prove their identity?) from **business match** (does the authenticated data match what you expected?).


| Outcome                                         | Request status                       | End-user experience                         | POI / webhook | Your next step                                                                        |
| ----------------------------------------------- | ------------------------------------ | ------------------------------------------- | ------------- | ------------------------------------------------------------------------------------- |
| Discovery mode (no claim values provided)       | `completed`, `claims_matched: true`  | Success                                     | Delivered     | Use `result` to identify the authenticated user                                       |
| Authentication succeeded, claims matched        | `completed`, `claims_matched: true`  | Success                                     | Delivered     | Auto-approve or apply your own checks                                                 |
| Authentication succeeded, claims mismatched     | `completed`, `claims_matched: false` | Success                                     | Delivered     | Review `result`, `mismatched_claims`, and POI; approve, reject, or send a new request |
| Authentication not completed                    | `pending`                            | Can retry via the same link (within 7 days) | Not sent      | Wait for the user or expire the request                                               |
| Authentication failed (policy, technical error) | `pending` or error                   | Failure shown to user                       | Not sent      | Investigate or send a new request                                                     |


When retrieving a completed identification request via the API, the following fields describe the comparison outcome:

- `claims_matched` (`true` / `false`) — whether all non-blank required claims matched. `true` in discovery mode (no values to compare) as well as when all provided values matched.
- `mismatched_claims` — per-claim expected vs actual values when `claims_matched` is `false`.
- `claims_comparison_errors` — human-readable comparison messages.
- `result` — the authenticated user's identity data (always present on completed requests).



## Identification Requests API

In addition to the no-code solution provided by the [eeID manager](https://eeid.ee), the eeID Identification Service offers a robust API for handling identification requests. This API allows developers to programmatically create, manage, and retrieve identification requests, providing greater flexibility and integration capabilities for applications.

### API Features

- **Create Identification Requests**: Easily submit new identification requests by providing the necessary claims, including the subject identifier (`sub`), full name (`name`), `country` or `birthdate`. This allows for automated request creation directly from your application.
- **Retrieve Identification Requests**: Access existing identification requests to check their status, comparison outcome (`claims_matched`, `mismatched_claims`, `claims_comparison_errors`), or retrieve detailed information including the authenticated `result`. This feature enables applications to monitor the progress of requests and respond accordingly.
- **Proof of Identity Request**: Retrieve the proof of identity document in PDF format for a specific identification request. This feature is essential for applications that require access to verified identity documents for further processing or record-keeping.
- **Authorization**: The requests must be authenticated using a valid access token. Ensure that the token is included in the request header as follows:

```
Authorization: Bearer {access_token}
```



### API Documentation

Comprehensive API documentation is available for the eeID Identification Service. You can access it here: [eeID Identification Service API Documentation](https://internetee.github.io/eeID-ident-api-doc/).

For additional testing, the API is also available in Postman. You can explore the available endpoints, request parameters, and response formats directly in the Postman collection:

![Run In Postman](https://run.pstmn.io/button.svg)

# eeID Signing

The signing service produces a **qualified electronic signature** on a document, using the same
methods your users already authenticate with. What comes out is an ASiC-E container — the format
DigiDoc4 opens, SiVa validates, and an Estonian counterparty expects.

A qualified signature is legally equivalent to a handwritten one across the EU
([eIDAS Art. 25](https://eur-lex.europa.eu/eli/reg/2014/910/oj)). Only methods that put the
signing key under the signer's sole control can produce one, which is why signing is offered with
Smart-ID, Mobile-ID and the ID card, and not with every method eeID can authenticate.

The hosted page signs with **Smart-ID**, **Mobile-ID** and the **ID card**. **Smart-ID+ cannot be configured for signing** — see [Which methods are offered](#which-methods-are-offered).

Your backend creates a signing and sends the signer to a page eeID hosts, or drives its own
interface and uses eeID only to build the container. Either way you authenticate with the
`Client ID` **and** `Secret` **of a signing service** over HTTP Basic — there is no separate token
step.

## Should you use it?

Use the **hosted page** when you want signing to work without building one: eeID shows the
document, takes the explicit confirmation that makes the signature mean anything, walks the signer
through their method, and hands you back a finished container.

Use the **headless endpoints** when you have your own signing interface, or when you cannot send
a customer's document to a third party at all. In hash-only mode you send digests instead of
files, and eeID never receives the document.

Both are the same API and the same signing, and a service may use either at any time.

## Requirements

- A registered and approved service of type **Signing** — see
[Setting up a signing service](#setting-up-a-signing-service)
- Its `Client ID` and `Secret`, used from your backend only
- At least one signing method — Smart-ID, Mobile-ID or the ID card — selected on the service
- At least one signing redirect URI registered on the service

Signing is priced per completed signature and per method, separately from authentication. A signing that the signer abandons or refuses is not charged. See [Billing](#billing).

## Setting up a signing service

Signing is a **type of service**, beside authentication and identification. A service has one
type, so signing is not something you switch on for an authentication service: it is a service
of its own, with its own `Client ID` and `Secret`. The credentials of an authentication or
identification service are refused with `403` when they create a signing.

An existing authentication service can be changed to type **Signing** when it is edited, but it
then stops being an authentication service: its callback URLs and scopes are cleared, and its
methods narrow to the ones that can sign. Register a second service instead if you still need
the first to sign users in.

In [eeID manager](https://eeid.ee), [create a new service](#creating-a-new-service) and:

1. Choose **Signing** as the **Type**. The form narrows to what signing reads.
2. Choose the **Environment** — `Test` is free.
3. In **Signing methods**, pick the methods a signer may use, per country. Only Smart-ID,
  Mobile-ID and the ID card are offered, because only they can sign.
4. In **Signing redirect URIs**, add every address a signer may be returned to, one per line. At
  least one is required.
5. Tick **Allow several signatures on one document** only if you need it — see below.
6. Submit the service for approval.

Methods are offered for the environment you chose, and the service is refused without at least
one that can sign. Once a service is approved, changes to its signing methods, signing redirect
URIs and the several-signatures setting apply at once, without another approval.

A signing service has no OIDC callback URLs, scopes, logo or consent settings, and its
credentials cannot be used to authenticate users. If you need both, register two services.

A `redirect_uri` that is not on the registered list is refused when you create a signing. The
list is compared exactly — a prefix is not a match, which is what stops a registered address
being used to reach somewhere else. `http` addresses are accepted, for local development; use
`https` for anything else.

**Several signatures on one document is off unless you ask for it.** Without it,
`[container](#adding-a-signature-to-a-signed-container)` is refused with `403`. It is a separate
switch because a document that collects signatures from several people raises a question eeID
cannot yet answer: a signer's identity code sits inside their signature, which shares a container
with everyone else's, so one person asking to be erased cannot be fully honoured without
destroying the other signers' only proof that they signed. A service signing with one signer is
not exposed to that and does not have to wait for it to be settled.

Decide this **before a document's first signature**. A service that collects one signature per document drops its copy of the documents as soon as the container exists, so switching the setting on afterwards does not make an already signed document countersignable: eeID no longer holds the bytes to build the next container from, and a further round on it is refused with `400`. Switching it off again does not drop documents already kept for signed documents; they go with the container, a day after the last signature.

## How it works

Four steps, and only the second one involves a browser.

1. Your backend calls `POST /api/signing/sessions` with the document, and receives a
  `signing_uuid` and a `sign_url`.
2. You send the signer to `sign_url`. eeID shows them the document, asks them to confirm it, and
  takes them through their signing method.
3. eeID tells your server what happened — through your `postback_url`, or when you ask
  `GET /api/signing/sessions/{signing_uuid}`.
4. You collect the container from
  `GET /api/signing/sessions/{signing_uuid}/container`.

**Keep the** `signing_uuid`**.** It is your handle on the signing and it outlives the signer's
session. The `session_token` inside `sign_url` is the *signer's* capability: it opens the signing
page and the signed document, it expires with their session, and it should not appear in your
logs or your URLs.

## API reference

The whole surface. Every endpoint is authenticated with HTTP Basic using your signing service's
`Client ID` and `Secret`, takes and returns JSON unless noted, and is scoped to your own service
— a `signing_uuid` belonging to another service answers *not found*.


|            | Endpoint                               | What it does                                                                                                                                                                                                               |
| ---------- | -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **POST**   | `/api/signing/sessions`                | [Creates a signing](#creating-a-signing). Documents as bytes or digests, or a [container to add a signature to](#adding-a-signature-to-a-signed-container). Answers `201` with `signing_uuid`, `session_token`, `sign_url` |
| **GET**    | `/api/signing/sessions/{id}`           | [What happened to it](#asking) — `status`, `signatures`, `documents`, `container_hash`, `signer_can_retry`, `purged_at`, `erased_at`                                                                                       |
| **GET**    | `/api/signing/sessions/{id}/container` | [The signed ASiC-E](#collecting-the-signed-document), as `application/vnd.etsi.asic-e+zip`. In hash-only ingest, the hashcode container to merge into. `404` while there is none                                           |
| **DELETE** | `/api/signing/sessions/{id}`           | [Purges the content](#purging-and-erasing) — documents and container; who signed stays. `signer_id_code` or `erase_signers` erases instead. Cannot be undone                                                               |
| **POST**   | `/api/signing/sessions/{id}/prepare`   | [Headless](#signing-without-the-hosted-page): send the certificate, receive the digest to sign                                                                                                                             |
| **POST**   | `/api/signing/sessions/{id}/sign`      | [Headless](#signing-without-the-hosted-page): send the signature value, receive the container                                                                                                                              |
| **POST**   | *your* `postback_url`                  | [What eeID sends you](#learning-the-outcome) from the hosted page: `signer_signed`, `signing_completed`, `signing_failed`                                                                                                  |


`{id}` is always the `signing_uuid` from the create response, never the `session_token`.

Two things this table cannot show, and both catch people out: **there is no** `signing_method`
**parameter** on create — the service's configuration and the signer decide ([why](#which-methods-are-offered))
— and the browser-facing `sign_url` is not part of this API. Your backend never calls it; the
signer's browser does.

## Creating a signing

> Create a signing

```shell
curl -X POST https://auth.eeid.ee/api/signing/sessions \
  -u "$EEID_CLIENT_ID:$EEID_CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{
        "purpose": "Contact data disclosure request",
        "redirect_uri": "https://www.example.com/signing/done",
        "postback_url": "https://www.example.com/hooks/eeid-signing",
        "signer": { "id_code": "40504040001", "country_code": "EE" },
        "documents": [
          {
            "filename": "contract.pdf",
            "mime_type": "application/pdf",
            "content": "JVBERi0xLjQKJc..."
          }
        ]
      }'
```

> Response

```json
{
  "signing_uuid": "d51dfc24-3060-4e03-8086-66886022d04f",
  "session_token": "TgElGo4lzD99XIIfKd-3JEkc6vNWzFxFkVnUVY9ZgpM",
  "sign_url": "https://auth.eeid.ee/sign/TgElGo4lzD99XIIfKd-3JEkc6vNWzFxFkVnUVY9ZgpM",
  "ingest_mode": "full_file",
  "expires_in": 1800,
  "status": "pending"
}
```


| Parameter      | Required                                  | Description                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| -------------- | ----------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `documents`    | yes, unless `container` or `signing_uuid` | At most 10, at most 5 MB each. Not together with `container` or `signing_uuid`. See below                                                                                                                                                                                                                                                                                                                                                       |
| `container`    | instead of `documents`                    | A signed ASiC-E, Base64-encoded, to [add a signature to](#adding-a-signature-to-a-signed-container). At most 50 MB                                                                                                                                                                                                                                                                                                                              |
| `signing_uuid` | instead of `documents`                    | A signing eeID already holds. Starts a new round on it — no documents, because eeID kept them. Use it when a round ended without a signature: re-uploading the same bytes makes a second signing record of the same document. Only while eeID still holds the documents — see [Retention](#retention)                                                                                                                                           |
| `purpose`      | no                                        | What the signature is for. Shown on the signing page **and**, for Smart-ID and Mobile-ID, on the signer's phone as "Sign *document* — *purpose*". The phone shortens it — Mobile-ID shows about 40 characters — so put what matters first. Not shown for the ID card                                                                                                                                                                            |
| `signer`       | no                                        | Who is expected to sign: `id_code`, `country_code`, `name`, `document_number`. With a Smart-ID `document_number` the signer is not asked to identify themselves and their device is prompted once instead of twice; `country_code` preselects the country on the signing page. `id_code` does not fill in the form — the signer types their own. It is a hint, not a restriction — the record names whoever the signing certificate says signed |
| `locale`       | no                                        | Which language the signing page opens in: `et`, `en` or `ru`. `ui_locales` is accepted as an alias, and of a comma-separated list the first entry is used, so an OIDC `ui_locales` string passes through unchanged. An unrecognised value is ignored rather than refused, and the signer can always switch language on the page. Adding `?lang=et` to `sign_url` does the same                                                                  |
| `redirect_uri` | no                                        | Where the signer goes when they leave the result page. Must be one of the service's signing redirect URIs                                                                                                                                                                                                                                                                                                                                       |
| `postback_url` | no                                        | Where eeID tells your server what happened. Must be an absolute `http(s)` URL whose host resolves to a public address; use `https`                                                                                                                                                                                                                                                                                                              |


`sign_url` and `session_token` are good for `expires_in` seconds — 30 minutes. The clock restarts
each time the signing moves a step forward, so it is 30 minutes of inactivity rather than 30
minutes in all.

### Sending documents, or only their digests

**Full file** — send `content`, the document Base64-encoded. eeID shows it to the signer, builds
the finished container and serves it back to you.

**Hash only** — send `sha256`, `sha512` and `byte_size` instead, and no `content`. eeID never
receives the document; you show it to the signer and assemble the final container yourself
from the **hashcode container** eeID produces.

Pick full file unless you have a reason not to. Hash-only exists for documents you cannot hand
to a third party, and it moves two jobs to you — showing the signer what they are signing, and
merging the container — in exchange for eeID never holding the file.

> A hash-only document

```json
{
  "filename": "contract.pdf",
  "mime_type": "application/pdf",
  "sha256": "3HrAuqu4vi4g/WLhYsVVj/M04/H9CS52XugUKCfxZBo=",
  "sha512": "z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==",
  "byte_size": 18
}
```

The digests are Base64 of the raw digest bytes, not hex. eeID derives the mode from what you send;
a request that mixes files with digests is refused, because eeID either holds every document or
none, and half of each is a container it cannot assemble.

An already signed `.asice` is not a document to sign. Signing one as a file nests it inside a new container carrying a single signature — the new one — leaving the original a level down where no validator and no signature list will look, so it reads as though the new signature had replaced the earlier ones. To add a signature to a container, send it as `container`.   
  
eeID refuses it when it can see it: with `content` it recognises a signed ASiC-E and answers `400`. In **hash-only** ingest it cannot, because only digests arrive and nothing about a digest says "container".

A **filename is a filename, not a path**. Separators, `..` anywhere in the name (so
`report..pdf` too), leading dots and control characters are refused, as is a name over 255
characters: the name becomes an entry inside the signed container, and a container that writes
outside its extraction directory is not something eeID will sign for you. Each document in a
signing needs its own name, and an empty document — or a `byte_size` of 0 — is refused.

**Not every file type is accepted** when you send `content`. eeID takes PDF, Word and Excel
(`.docx`, `.xlsx`, `.doc`, `.xls`), OpenDocument text and spreadsheets, plain text, CSV, XML
(`application/xml` or `text/xml`), and JPEG, PNG and TIFF images. Anything else is refused
with `422`, and the response names the document — including XML-based formats such as SVG or
XHTML, which a browser would render rather than show. Like every file that is not a PDF, an
XML document is offered to the signer as a download, not displayed on the signing page. `mime_type` is optional — eeID works it out from the bytes and the filename when you
leave it out — but what you declare is what the container's manifest will say.

### Adding a signature to a signed container

> Add a signature to a container that already has one

```shell
curl -X POST https://auth.eeid.ee/api/signing/sessions \
  -u "$EEID_CLIENT_ID:$EEID_CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{
        "purpose": "Second signature on the contract",
        "redirect_uri": "https://www.example.com/signing/done",
        "container": "UEsDBBQACAgIAAAAAAA..."
      }'
```

> Response — the same signing, and a new signer to send

```json
{
  "signing_uuid": "d51dfc24-3060-4e03-8086-66886022d04f",
  "session_token": "kK2mDq7pVn4tZ1sXbYcR8fLhJ0wEuQiA3oNgTzM5vBs",
  "sign_url": "https://auth.eeid.ee/sign/kK2mDq7pVn4tZ1sXbYcR8fLhJ0wEuQiA3oNgTzM5vBs",
  "ingest_mode": "full_file",
  "expires_in": 1800,
  "status": "signed"
}
```

Send `container` **instead of** `documents` and eeID adds a signature to a container that
already has one. That is all a multi-signature ASiC-E is: signatures sit side by side in the
same container, each over the same documents, and DigiDoc4 lists them.

**Your service has to be permitted this**, and is not by default: without
**Allow several signatures on one document**
([setting up a signing service](#setting-up-a-signing-service)) a request carrying `container`
is refused with `403`. The permission has to be in place before the document's *first*
signature — a document signed while the service collected one signature per document cannot be
countersigned later, and is refused with `400`.

**When eeID still holds the signing, you do not need to upload anything.** Send its
`signing_uuid` instead of `container` and eeID starts the next round from the container it
already has. `container` is for a container eeID is not holding — one signed elsewhere, or a
hash-only one whose documents only you have.

**Each next signer has a day.** eeID holds a signing's content for one day from its latest
signature, and every signature starts that day again ([Retention](#retention)). Send the next
signer within a day of the previous one; after that a round started with `signing_uuid` is
refused with `400`.

The documents are not sent again — eeID takes them out of the container, along with the media
type each one is declared as in `META-INF/manifest.xml`. The signatures already on it travel
through untouched, and what comes back has one more.

From the response onwards nothing is different: send the signer to `sign_url`, they pick a
method and sign, and you collect the container as usual. The next signer identifies themselves
on the signing page, so a different signer needs no extra parameter.

`ingest_mode` tells you which kind of container you sent. A complete ASiC-E carries the
documents, so ingest is `full_file` and eeID assembles the finished container for you. A
**hashcode** container carries none, so ingest is `hash_only` and you merge your own bytes into
the result, exactly as you would on a first signature.

**One round at a time.** Each round rewrites the container, so two signers starting from the
same container produce two containers with one new signature each — and those cannot be
combined. Feed the container from round N into round N+1, and wait for each to finish.

You may still hand out several `sign_url`s at once: the invitations are parallel and only the
signing itself is serialised. A headless `prepare` for a document another round holds answers
`409`, and on the hosted page the signer simply waits — eeID retries for about half a minute
before giving up, on the expectation that a round is seconds from finishing or minutes from
expiring.

**Rounds on a container eeID produced are one signing.** eeID recognises its own container by
hash — the latest one it built for your service — and adds the round to the signing that
container belongs to: the response carries the *same* `signing_uuid`, and
`[signatures](#asking)` on the status response lists every round with its signer, method and
outcome. You can name the signing yourself by sending `signing_uuid` alongside `container`.

A container eeID has never seen — signed elsewhere, or an earlier version than the latest —
starts a new signing with a new `signing_uuid`. That is a real capability rather than an error,
but eeID knows nothing about the signatures already inside it: `signatures` lists only the
rounds eeID ran.

`status` in the response is the signing's, not the new round's. A document that already carries
a signature reads `signed` — as in the example — while the next signer is still to come; a
signing new to eeID reads `pending`.

### Which methods are offered

**You do not choose.** The methods and countries a service signs with are configured on the
signing service in [eeID manager](https://eeid.ee), and the signer picks among them — the same
arrangement as authentication. Smart-ID, Mobile-ID and the ID card can be configured, and the
hosted page has a flow for each.

A `signing_method` parameter on this endpoint is **refused**, rather than ignored, so that a
caller who sends one finds out. What a signer is offered is fixed when the signing is created:
editing the service while somebody is mid-flow does not change the choice in front of them.

Smart-ID+ is a separate method, not a variant of Smart-ID: in eeID it is the device-link flow,
a deeplink into the app on mobile and a QR code on desktop. Signing drives the notification API
only, so **Smart-ID+ is not a signing method at all** — a signing service cannot select it.
Showing the notification flow to somebody who picked Smart-ID+ would be a different experience
billed as the one they chose.

## What the signer sees

The page names each document, shows its size and SHA-256, shows your `purpose`, and links the
document so it opens in a new tab — a PDF is displayed there by the browser, anything else
downloads, and the signing page itself is never navigated away from. In **hash-only** ingest
there is no link, because eeID has no file to serve: the page says the document is held by the
service that asked for the signature, and showing it is your job.

Nothing reaches the signer's device until they have confirmed the document explicitly — a
signature means nothing if the signer never saw what they were signing. The only other way out
of that first page is **Cancel**, which ends the round and tells you so at once rather than
leaving the signing pending until it expires.

Then the signer picks a method — and a country, when the service offers more than one — and it
runs:


| Method        | What the signer does                                                                                                                                                                                                             |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Smart-ID**  | Enters their identity code. Their phone is asked twice: once to confirm which Smart-ID account signs, then for PIN2 with the verification code the page displays. With a `document_number` in `signer` the first step is skipped |
| **Mobile-ID** | Enters their phone number and identity code. Their phone is asked once, for PIN2 with the verification code the page displays                                                                                                    |
| **ID card**   | Needs the [Web eID](https://web-eid.eu) extension and a card in a reader on the machine the page is open on. The card is read, then PIN2 is asked for once                                                                       |


The page says how many prompts to expect before the first one arrives. A mistyped identity code
or phone number is not a failed signing: nothing has been asked of a device yet, so the signer
is shown the error and the form again, and you are told nothing.

It ends on a result page. After a signature it offers the signed container to download — except
in hash-only ingest, where eeID has no finished container to offer — and **Continue**, which
takes the signer to your `redirect_uri` if you gave one. After a round that failed technically
it offers **Try signing again** first.

The signer may open `sign_url` on a different device from the one that started the flow — it is
addressed by a token rather than a cookie precisely so a link can be handed over. A link whose
session has expired opens an error page saying so; start a new round with `signing_uuid` to give
the signer a fresh one.

For Mobile-ID the page checks the phone number (3–15 digits) and the identity code before
anything is sent to SK; for Smart-ID it checks the identity code for Estonia and Lithuania.

## Learning the outcome

> A postback

```json
{
  "event": "signing_completed",
  "signing_uuid": "d51dfc24-3060-4e03-8086-66886022d04f",
  "status": "signed",
  "state": "COMPLETED",
  "signing_method": "smart-id",
  "signed_at": "2026-09-16T12:00:00Z",
  "container_hash": "53a027853a0c31210980fc65ff49ca02c9446d02568a6beb46756c68538e14df",
  "container_available": true
}
```

If you gave a `postback_url`, eeID POSTs to it. The event is also sent as the `X-EEID-Event`
header. Fields with no value are left out of the body.


| Event               | Meaning                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `signer_signed`     | The signature arrived and the signer's device is released. The container does not exist yet                                                                                                                                                                                                                                                                                                                       |
| `signing_completed` | The container exists and validated. Collect it                                                                                                                                                                                                                                                                                                                                                                    |
| `signing_failed`    | The round ended without a signature. `state` is `CANCELED` when the signer pressed **Cancel** on eeID's page and `FAILED` for anything else; `error_code` says why — `SID_USER_REFUSED` for a signer who refused on their phone, `SIGNATURE_VALIDATION_ERROR` for a container that did not validate, `SIGNING_CERTIFICATE_REVOKED` for a signer whose signing certificate the OCSP check found revoked, and so on |


Postbacks come from the hosted page. On the [headless path](#signing-without-the-hosted-page) a
successful `sign` answers with the result itself and sends no `signer_signed` or
`signing_completed`; a headless round that fails still sends `signing_failed`.

`signing_failed` **is not always the last word.** A round that ended with `state` `FAILED` can be
tried again on the same link — a technical failure, a timeout, a container that did not validate,
a signer who refused on their phone, and also a revoked certificate, which the signer can get past
by choosing another method, since each method signs with its own certificate: nothing was signed,
so eeID keeps the document, the signer's confirmation of it and their place in the flow, and the
result page offers them **Try signing again**. If they succeed, `signing_completed` follows and
supersedes the failure. Handle postbacks so that the latest one wins rather than treating the
first `signing_failed` as final.

When a link is spent — cancelled, or the session expired — you do not have to upload the document
again to get another, as long as eeID still holds it ([Retention](#retention)). `POST /api/signing/sessions` with `signing_uuid` and nothing else starts a
fresh round on the signing eeID already holds, and answers with a new `sign_url` and the *same*
`signing_uuid`, so it stays one record for one document. It works whether the last round failed,
was cancelled or simply ran out, and while the document is unsigned it also returns the signing to
`pending`. A document that already carries a signature is a countersignature, so the service must
be permitted several signatures per document.

A signer who pressed **Cancel** is different: that was their own decision, and their link is
spent. Both arrive as `signing_failed` because you need the same thing from both — stop waiting —
and both read `failed` on the signing. To tell them apart, read `signer_can_retry` on the status
response: true only while the signer's link can still produce a signature. It is false for a
cancellation, false once the session has expired, and false while a signing is still in flight.

**Do not rely on the redirect to tell you anything.** It only fires if the signer chooses to come
back, and they may have closed the tab — the signature is produced regardless — or opened the link
on their phone while your session is on their laptop.

When they do come back, eeID adds `signing_uuid` and `status` to your `redirect_uri`, keeping any
query it already had: `?signing_uuid=d51dfc24-…&status=completed`. That `status` is where the
signer's session ended — `completed`, `failed` or `canceled` — not the signing's status from the
API, and the `session_token` is never in it. Treat it as a hint for what to show, and ask the API
for the answer.

### Verifying a postback

> Verifying in Ruby

```ruby
timestamp = request.headers['X-EEID-Timestamp']
expected  = 'sha256=' + OpenSSL::HMAC.hexdigest(
  'SHA256', client_secret, "#{timestamp}.#{request.raw_post}"
)

unless OpenSSL.secure_compare(expected, request.headers['X-EEID-Signature'].to_s)
  head :unauthorized and return
end
```

Your postback endpoint is public and unauthenticated: anything on the internet can POST to it, and
a service that acts on `signing_completed` would be acting on whatever arrived. Every delivery
carries `X-EEID-Signature`, an HMAC-SHA256 over `"<X-EEID-Timestamp>.<raw body>"` keyed with your
client secret, sent as `sha256=<hex>`. `X-EEID-Timestamp` is in Unix seconds.

Use the **raw** body, exactly as received. Reject a timestamp far from your own clock — the
timestamp is inside what is signed so that a delivery captured today cannot be replayed at you
tomorrow.

This differs from the [identification webhook](#eeid-identification), which signs the body alone with `X-HMAC-Signature`. Signing postbacks include the timestamp, so the two verifications are not interchangeable.

A delivery that does not answer 2xx within 10 seconds is retried with backoff, up to five times,
so make handling idempotent. Retries stop when the signer's session expires — 30 minutes after
its last step — or when you `DELETE` the signing, so a postback is a prompt, not a guarantee. If
one does not arrive, ask instead.

### Asking

> Ask what happened

```shell
curl https://auth.eeid.ee/api/signing/sessions/d51dfc24-3060-4e03-8086-66886022d04f \
  -u "$EEID_CLIENT_ID:$EEID_CLIENT_SECRET"
```

> Response

```json
{
  "signing_uuid": "d51dfc24-3060-4e03-8086-66886022d04f",
  "status": "signed",
  "signing_method": "smart-id",
  "ingest_mode": "full_file",
  "signed_at": "2026-09-16T12:00:00Z",
  "container_hash": "53a027853a0c31210980fc65ff49ca02c9446d02568a6beb46756c68538e14df",
  "container_available": true,
  "signer": { "id_code": "40504040001", "country": "EE", "name": "OK TESTNUMBER" },
  "signatures": [
    {
      "uuid": "9f1a5d2e-1111-2222-3333-444455556666",
      "sequence": 1,
      "signer_id_code": "40504040001",
      "signer_country": "EE",
      "signer_name": "OK TESTNUMBER",
      "signing_method": "smart-id",
      "status": "signed",
      "signed_at": "2026-09-16T12:00:00Z",
      "erased_at": null
    }
  ],
  "documents": [
    {
      "uuid": "0b7c3e1a-5555-6666-7777-888899990000",
      "filename": "contract.pdf",
      "mime_type": "application/pdf",
      "byte_size": 18,
      "sha256": "3HrAuqu4vi4g/WLhYsVVj/M04/H9CS52XugUKCfxZBo=",
      "sha512": "z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==",
      "stored": false
    }
  ],
  "signer_can_retry": false
}
```

`status` is `pending`, `signed`, `failed` or `expired`. A signer who refused or cancelled shows as
`failed`: from your side both mean the same thing — stop waiting. This answers from eeID's durable
record, so a signing that finished a day ago is still reported. Top-level fields with no value are
left out.

A signer's session running out does not change `status`: a signing nobody finished still reads
`pending`, with `signer_can_retry` false, until eeID declares it `expired` — a day after it was
created. Read `signer_can_retry` rather than waiting for `expired`.

`signer_can_retry` says whether the signer's link can still produce a signature. A round that
ended `FAILED` can be tried again on the same link, and then `signing_completed` follows the
`signing_failed` you already received — so this is how you tell "failed, and they may yet sign"
from "failed, and that is the end of it". It is true only for such a round with a live session:
false for a cancellation, false once the session has expired, and false while a signing is still
in flight. On the headless path it does not apply — see [below](#signing-without-the-hosted-page).

`signatures` lists every signature on the document, in the order they were collected — sequence,
signer, method, `status` and `erased_at` each. `signer` above is the first of them, kept for
callers written before a document could carry several; note that it says `country` where the
request says `country_code`. A document reads `signed` once **anybody**
has signed it, so a `pending` entry in `signatures` beside a `signed` status is a round still
waiting for its signer, not a contradiction.

The rest says what eeID still holds. `container_available` is whether the container can be
[collected](#collecting-the-signed-document) right now, and `documents` lists each document with
its digests and whether eeID still has its bytes (`stored`). A document's name outlives its
content and goes when the signers are [erased](#erasing-a-signer), so `filename` can be `null`;
match documents on `uuid` or the digests, not on the name. `purged_at` is set once the content has been [purged](#purging),
whether you asked for it or [retention](#retention) did, and `erased_at` once every signer has
been [erased](#erasing-a-signer) — a signing can have either without the other. Erasing one
person while others remain sets `erased_at` on their entry in `signatures` only. The response
also carries `ingest_mode`, `signing_method` and `signed_at`.

## Collecting the signed document

> Collect the container

```shell
curl https://auth.eeid.ee/api/signing/sessions/d51dfc24-3060-4e03-8086-66886022d04f/container \
  -u "$EEID_CLIENT_ID:$EEID_CLIENT_SECRET" \
  -o contract.asice
```

An ASiC-E container carrying an XAdES signature with an RFC 3161 timestamp and an OCSP response —
what "long-term valid" means, and what lets the signature still be verified years later when the
certificate has expired.

In **hash-only** ingest this is the hashcode container instead: the same signature, with
`META-INF/hashcodes-sha256.xml` and `-sha512.xml` in place of the documents eeID never
received. Its filename ends in `-hashcode.asice` so it cannot be mistaken for a finished
document, and [finishing it](#finishing-a-hash-only-container) is the last step.

`container_hash` in the status response is the SHA-256 of that file, so you can prove which one
you received.

**Collect it promptly and keep your own copy.** eeID stores the container for **one day** from its
latest signature and then purges it — the hash-only container as well, since it carries every
signer's certificate. Collect it when the [postback](#learning-the-outcome) arrives rather
than on a later batch run. The record that the signing happened, and the digests of what was
signed, remain.

## Signing without the hosted page

For an interface of your own, where you drive the signing method yourself. eeID never speaks to
Smart-ID, Mobile-ID or a card here, and the signer never sees an eeID page. You create the
signing as usual, ignore its `sign_url`, and make two calls before its session expires.

> Prepare

```shell
curl -X POST https://auth.eeid.ee/api/signing/sessions/$UUID/prepare \
  -u "$EEID_CLIENT_ID:$EEID_CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "certificate": "MIIHQTCCBsigAwIBAgIQ...", "signing_method": "id-card" }'
```

> Response

```json
{
  "signing_uuid": "d51dfc24-3060-4e03-8086-66886022d04f",
  "state": "PREPARED",
  "digest_algorithm": "SHA512",
  "digest": "WKQbl4weJ6pZcJYqpsAQMY/06NYknwtAd/HjLMxydx9W...",
  "data_to_sign": "PGRzOlNpZ25lZEluZm8geG1sbnM6ZHM9Imh0dHA..."
}
```

You send the signer's **signing certificate**, as PEM or Base64-encoded DER — eeID cannot fetch
it, because it is not driving the method — and receive the digest of the XAdES `SignedInfo` that
eeID built. `data_to_sign` is what the digest was taken over, for a caller that hashes it
themselves.

`signing_method` is required here, and this is the only endpoint that takes it: there is no
signer page on this path, so nobody else can say which method signed. It must be one the service
is configured for — `smart-id`, `mobile-id` or `id-card`.

Sign the `digest`, never the document. The signature commits to the `SignedInfo`, which itself commits to the document digests *and* to the signer's certificate. Hashing the document and signing that produces a signature which verifies against nothing, inside a container that looks perfectly plausible.

Note that the signing certificate is a different certificate from the authentication one, for
every method: only the signing certificate carries non-repudiation and the qualified policy, so
a certificate kept from a login cannot be reused here.

> Submit the signature

```shell
curl -X POST https://auth.eeid.ee/api/signing/sessions/$UUID/sign \
  -u "$EEID_CLIENT_ID:$EEID_CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{ "signature_value": "gKK+PrWSzFbFCy5UD2ej2Gfgkm..." }'
```

eeID verifies the signature against the prepared data before building anything around it, adds the
timestamp and OCSP response, validates the result, and records it. The call is synchronous: there
is no browser to keep responsive, and those round-trips happen inside the request.

The answer carries `status`, `signed_at`, `container_hash` and `container_available`; collect
the container [as usual](#collecting-the-signed-document). No `signer_signed` or
`signing_completed` postback follows — this answer is the result.

The two calls go in order: `prepare` on a signing that has already been prepared, or `sign`
before `prepare`, is refused with `400`. A `sign` whose signature does not verify is refused with
`400` and leaves the round prepared, so you can send `sign` again with a corrected value. A `sign`
that answers `422` has failed the round; `prepare` is not accepted on it again, so start a new
round with `signing_uuid` and prepare that.

### Finishing a hash-only container

In hash-only mode the response carries `hashcode_container` — an ASiC-E whose data files have been
replaced by `META-INF/hashcodes-sha256.xml` and `-sha512.xml`, because eeID never had the files.

The same container is also what `GET …/container` serves for a hash-only signing, so this step
applies whether you drove the signing yourself or sent the signer to eeID's page.

To finish it: copy every entry, drop those two manifests, and add your own bytes. Two details are
not cosmetic:

- the `mimetype` entry must stay **first** and **stored** (uncompressed), with no ZIP64 extra
field — otherwise libdigidocpp refuses the container while other validators still call it valid,
which is a bug you will find only when someone cannot open your document;
- check each file's hash and size against the manifests before inserting it. Nothing else
guarantees that the bytes you are adding are the bytes that were signed.

Until it is finished the container cannot be opened: DigiDoc4 reports that it cannot find the
document inside it. eeID's result page offers no download in hash-only mode either, so if the
signer should have a copy of the signed document, sending them the finished container is yours to do.

> Finishing in Ruby (gems `rubyzip`, `nokogiri`)

```ruby
require 'zip'
require 'nokogiri'
require 'openssl'
require 'base64'

# files: { 'contract.pdf' => bytes, ... } -- every document that was signed, by file name
def finish_hashcode_container(hashcode_asice, files)
  entries = {}
  Zip::File.open_buffer(StringIO.new(hashcode_asice)) do |zip|
    zip.each { |e| entries[e.name] = e.get_input_stream.read if e.file? }
  end

  # 1. Check every file against BOTH manifests before adding it
  { 'SHA256' => 'META-INF/hashcodes-sha256.xml', 'SHA512' => 'META-INF/hashcodes-sha512.xml' }.each do |alg, path|
    declared = Nokogiri::XML(entries.fetch(path)).css('file-entry')
    raise 'files do not match the manifest' unless declared.map { _1['full-path'] }.sort == files.keys.sort

    declared.each do |entry|
      bytes = files.fetch(entry['full-path'])
      digest = Base64.strict_encode64(OpenSSL::Digest.new(alg).digest(bytes))
      raise "#{alg} mismatch: #{entry['full-path']}" unless digest == entry['hash']
      raise "size mismatch: #{entry['full-path']}" unless bytes.bytesize == entry['size'].to_i
    end
  end

  # 2. Rebuild: mimetype first and stored, no ZIP64; drop the hashcode manifests; add the files
  Zip.write_zip64_support = false
  Zip::OutputStream.write_buffer(StringIO.new(+'')) do |out|
    out.put_next_entry('mimetype', nil, nil, Zip::Entry::STORED)
    out.write(entries.delete('mimetype'))
    entries.each do |name, bytes|
      next if name.start_with?('META-INF/hashcodes-')

      out.put_next_entry(name)
      out.write(bytes)
    end
    files.each do |name, bytes|
      out.put_next_entry(name)
      out.write(bytes)
    end
  end.string
end

asice = finish_hashcode_container(File.binread('contract-hashcode.asice'),
                                  'contract.pdf' => File.binread('contract.pdf'))
File.binwrite('contract.asice', asice)
```

> Finishing in PHP (extension `zip`)

```php
<?php
// $files: ['contract.pdf' => bytes, ...] -- every document that was signed, by file name
function finish_hashcode_container(string $hashcodeAsice, array $files): string
{
    $in = tempnam(sys_get_temp_dir(), 'hc');
    file_put_contents($in, $hashcodeAsice);
    $src = new ZipArchive();
    if ($src->open($in) !== true) throw new RuntimeException('not a readable container');

    // 1. Check every file against BOTH manifests before adding it
    foreach (['sha256' => 'META-INF/hashcodes-sha256.xml', 'sha512' => 'META-INF/hashcodes-sha512.xml'] as $alg => $path) {
        $xml = simplexml_load_string((string) $src->getFromName($path));
        if ($xml === false) throw new RuntimeException("missing $path");
        $declared = [];
        foreach ($xml->{'file-entry'} as $entry) {
            $name = (string) $entry['full-path'];
            $declared[] = $name;
            $bytes = $files[$name] ?? throw new RuntimeException("not provided: $name");
            if (base64_encode(hash($alg, $bytes, true)) !== (string) $entry['hash']) throw new RuntimeException("$alg mismatch: $name");
            if (strlen($bytes) !== (int) $entry['size']) throw new RuntimeException("size mismatch: $name");
        }
        $given = array_keys($files);
        sort($declared);
        sort($given);
        if ($declared !== $given) throw new RuntimeException('files do not match the manifest');
    }

    // 2. Rebuild: mimetype first and stored; drop the hashcode manifests; add the files
    $outPath = tempnam(sys_get_temp_dir(), 'asice');
    $out = new ZipArchive();
    $out->open($outPath, ZipArchive::OVERWRITE);
    $out->addFromString('mimetype', (string) $src->getFromName('mimetype'));
    $out->setCompressionName('mimetype', ZipArchive::CM_STORE);
    for ($i = 0; $i < $src->numFiles; $i++) {
        $name = $src->getNameIndex($i);
        if ($name === 'mimetype' || str_starts_with($name, 'META-INF/hashcodes-')) continue;
        $out->addFromString($name, (string) $src->getFromIndex($i));
    }
    foreach ($files as $name => $bytes) {
        $out->addFromString($name, $bytes);
    }
    $out->close();
    $src->close();

    $asice = file_get_contents($outPath);
    unlink($in);
    unlink($outPath);
    return $asice;
}

$asice = finish_hashcode_container(file_get_contents('contract-hashcode.asice'),
                                   ['contract.pdf' => file_get_contents('contract.pdf')]);
file_put_contents('contract.asice', $asice);
```

Both examples refuse to finish when a file is missing, extra, or does not match its SHA-256,
SHA-512 or size, and both write `mimetype` first and stored. Validate the result with SiVa or
open it in DigiDoc4 once before relying on your own version.

## Purging and erasing

Two different requests, from two different people, and `DELETE` asks which one you mean.


| Call                                  | What it does                                                                                                           |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `DELETE /api/signing/sessions/{uuid}` | **Purge.** The source documents and the signed container go. Who signed, the file names and the validation result stay |
| `…?signer_id_code=<code>`             | **Erase one person.** Their name and identity code go from the record                                                  |
| `…?erase_signers=true`                | **Erase everybody** named on the document, and the file names                                                          |


None of them destroys the record that a signing happened: the uuid, the status, the timestamps,
the method, the result and the document digests remain in every case. That record names nobody, and deleting it
would erase the evidence eeID behaved correctly rather than anybody's personal data.

### Purging

> Purge: the content goes, the signers stay

```shell
curl -X DELETE https://auth.eeid.ee/api/signing/sessions/$UUID \
  -u "$EEID_CLIENT_ID:$EEID_CLIENT_SECRET"
```

> Response

```json
{
  "signing_uuid": "d51dfc24-3060-4e03-8086-66886022d04f",
  "purged": true,
  "purge": {
    "documents_removed": true,
    "container_removed": true,
    "signers_retained": [
      { "uuid": "9f1a5d2e-1111-2222-3333-444455556666", "sequence": 1 }
    ],
    "note": "The documents and the container are gone. Who signed is retained: this is a purge, not an erasure. To remove a signer, pass signer_id_code for one person or erase_signers=true for everybody on the document."
  }
}
```

For you finishing with a document before [retention](#retention) would remove it anyway. The
content goes — the files and the container — and the signing goes on saying who signed it, what
the files were called and what validation found, as it does once retention has removed the
content. A round still waiting for its signer is expired with
it, so a `sign_url` you have handed out stops working, and no further round can be started on a
purged signing.

**This is not an erasure and does not answer one.** If somebody has asked you to forget them, use
one of the calls below; a purge leaves their name and identity code in eeID's record.

### Erasing a signer

> Erase one person

```shell
curl -X DELETE "https://auth.eeid.ee/api/signing/sessions/$UUID?signer_id_code=38001085718" \
  -u "$EEID_CLIENT_ID:$EEID_CLIENT_SECRET"
```

> Response

```json
{
  "signing_uuid": "d51dfc24-3060-4e03-8086-66886022d04f",
  "erased": true,
  "erasure": {
    "complete": true,
    "signatures_erased": [
      { "uuid": "9f1a5d2e-1111-2222-3333-444455556666", "sequence": 1 }
    ],
    "retained": null,
    "signers_remaining": false
  }
}
```

For a data-subject erasure request that reaches you. You are the controller for the signings you
create; eeID is the processor, and this is eeID acting on your instruction.

A data-subject request comes from a person, not about a document, so name them. `erase_signers=true`
erases everybody on the document instead, for a request that covers all of them.

Their name, identity code and certificate data go from the record, including from the stored
result of the signature's validation. When they are the only person named on the
document, the file names go as well — a name such as `application_Mari_Maasikas.pdf` can be
personal data in itself — and so do the source documents and the signed container — the identity code is inside the
signature itself, so a container left behind would keep it.

**When somebody else signed the same document, the documents and the container stay**: the
container is the other signers' only proof that they signed, and a further round on it needs the
documents. Deleting them would answer one person's request by destroying other people's records.
Their code survives inside that container, which is why the response tells you rather than
reporting a clean success. Once every other named signer has been erased too, the last erasure
removes the documents and the container as well.

A `signer_id_code` that nobody on the document has answers `404`.

> When others signed too

```json
{
  "signing_uuid": "d51dfc24-3060-4e03-8086-66886022d04f",
  "erased": true,
  "erasure": {
    "complete": false,
    "signatures_erased": [
      { "uuid": "7c2e9b14-aaaa-bbbb-cccc-ddddeeeeffff", "sequence": 2 }
    ],
    "retained": {
      "container": true,
      "source_documents": true,
      "other_signatures": [1],
      "reason": "The container carries this signature together with 1 other signature(s), and is the only proof those were made. eeID has erased everything that names this person in its own records; their identity code remains inside their signature in the container."
    },
    "signers_remaining": true
  }
}
```

**Read the response rather than assuming.** It reports what was erased and whether anything had
to be kept. For a document with a single signature nothing does, and `erasure.complete` is
`true`. Where several people signed, `complete` is `false` and `retained` says what stayed — the
container, the source documents, which other signatures it carries — and why. eeID tells you when
it could not finish, because you are the one who has to answer the data subject.

**Collect anything you need first.** None of this can be undone.

## Retention

Two deadlines: the **content** of a signing goes after a day, and the **log** of it — who signed,
what, when and with what result — after three years.


| What                                                 | How long                                                   |
| ---------------------------------------------------- | ---------------------------------------------------------- |
| The documents you sent                               | Until the container exists, then purged immediately        |
| …on a service permitted several signatures           | 1 day from the latest signature                            |
| The signed container — full-file and hash-only alike | 1 day from the latest signature                            |
| The names of the documents and the container         | 3 years from the latest signature, with the signer         |
| The validation result                                | Kept; the signer and the file names in it go after 3 years |
| The content of a signing that never got a signature  | 1 day from when it was created                             |
| A signing nobody finished                            | `pending` for a day after it was created, then `expired`   |
| The signer — name, identity code, certificate data   | 3 years from the latest signature, then erased             |
| The record and the digests                           | Kept, naming nobody once the signers are erased            |
| The signer's flow state                              | 30 minutes after its last step, in memory, never on disk   |


**The content** is the files: the documents and the signed container. The hash-only container
goes too: eeID cannot read the documents in it, but it carries every signer's certificate.

**Every signature starts the day again.** On a document that collects several signatures, each
next signer has a day from the signature before theirs; the content goes a day after the last one.
A signing that is never signed keeps its content for a day from its creation, so a signer whose
attempt failed can still try again within that day — after it, start a new signing.

**The log** is everything about the fact of signing: who signed (name, identity code, certificate
data), when, by which method, the names of the files, their digests, the outcome and the result
of validation. It is kept for three years after the latest signature, the limitation period for
a claim, so a signature can be shown to have been made long after the file itself is gone. Then
the signer and the file names are erased, from the record and from the validation result — a
file name such as `application_Mari_Maasikas.pdf` can be personal data in itself. What remains is
that a signature was made, when, by which method, for which service, over which digests and with
what result — no longer anyone's personal data. Billing is built from that record alone.

Purging runs once a day, so something due goes **within a day of its date** — a one-day deadline
can take up to two. `purged_at` and `erased_at` on the [status response](#asking) say when it
happened. Once a signing's content is gone, a new round on it with `signing_uuid` is refused with
`400` — create a new signing instead.

[Purging](#purging) and [erasing](#erasing-a-signer) on request work at any time before these
deadlines.

The container carries the documents, so eeID does not keep a second copy of them — unless your
service may collect several signatures, because a further round needs the bytes to show the next
signer what they are signing and to merge the container again. That is the cost of the
capability: on such a service a document stays with eeID until a day after its last signature,
rather than for minutes.

The identity code appears inside every qualified signature by design — that is what makes it
attributable — so a signed container is personal data wherever it is stored, including in your
systems.

## Errors


| Status                     | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `400 Bad Request`          | An unregistered `redirect_uri`, a `signing_method` sent on create, a method your service may not use, none of the service's methods being available yet, `documents` sent together with `container` or `signing_uuid`, more than 10 documents, a hash-only document without `sha256`, `sha512` or `byte_size`, a filename that is a path, a document over the limit, a signed container sent as a document, a container that cannot be read, a `postback_url` that is not a public address, a headless call out of order or without its `certificate`, `signing_method` or `signature_value`, a signature that does not verify, or a further signature asked for on a signing whose documents eeID no longer holds or that has been erased |
| `401 Unauthorized`         | The client id or secret is wrong, or the service belongs to a different environment                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `403 Forbidden`            | On create: the credentials are not a signing service's, or the service has no signing method, or `container` — or `signing_uuid` on a document already signed — was sent by a service not permitted [several signatures on one document](#setting-up-a-signing-service)                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `404 Not Found`            | No such signing, or it belongs to another service — including any call other than create made with credentials that are not a signing service's. The two are one answer on purpose. Also a `signer_id_code` on `DELETE` that names nobody on the document, or a container asked for while there is none                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `409 Conflict`             | Either the signing has no open session — it expired after 30 minutes without a step, so start a new round with its `signing_uuid` — or another signature is being added to this document right now, in which case try again shortly. The message says which                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `422 Unprocessable Entity` | A document eeID will not accept — a file type that is not allowed, two documents with the same name, an empty file; `details` names it. A required parameter missing. Or, from `sign`, the signature was accepted but the container did not validate as a qualified signature, and the signing is recorded as failed                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `429 Too Many Requests`    | Rate limited — see below. `Retry-After` gives the seconds to wait                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `502 Bad Gateway`          | eeID could not reach a service it depends on. Retry later                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |


A container that does not validate is never returned. It would look like a signed document and not
be one, which is worse than returning nothing at all.

**Rate limits.** 600 requests a minute per client ID, and separately per IP address. Ten failed
authentications within 15 minutes from one client ID and address lock that pair out for the rest
of the window, so a wrong secret in a retry loop locks itself out quickly.

## Billing

Each signature is charged once it is in a container that validated: a document with three
signatures is three charges. The price is per method, set separately from authentication, and is
the one in force when the signature was made. Charges come from the prepaid balance of the
service's owner — the personal account or the organization — the same balance authentication
uses, and an owner whose balance runs out has its services suspended. They appear on the monthly
invoice as *Signings*, or *Authentications and signings*, with a line per service and method.

A signing in the `Test` environment is free, and stays free: its environment is fixed when it is
created, so moving the service to `Production` later does not bill earlier test signings.

## Signings in eeID manager

**Signings** in the main menu lists the signings of every service you own, on your personal
account and in each organization you belong to: date, signing id, service and method, signer,
number of signatures, environment and status, with your balance above. Search by service name,
signing id, signer name or identity code.

A signing's page shows what eeID holds for it: method, ingest mode, environment, when it was
signed, its status or error code, the container's name, size and hash, whether the content has
been purged and the signers erased, every signature with its signer and outcome, each document
with its size, SHA-256 and whether eeID still has the file, the validation verdict, and the
charges. Once the content has been purged the names of the container and the documents are no
longer shown, and an erased signer is shown only as erased.

The page is for looking, not for changing anything: the container cannot be downloaded there,
and purging or erasing is done through the [API](#purging-and-erasing).

## Test environment

A signing service in the `Test` environment uses `https://test-auth.eeid.ee`. Test signings are
free and produce real containers signed with **demo** certificates — they validate as test
signatures and have no legal effect.

Smart-ID and Mobile-ID are directed to SK's demo environments, as they are for
[authentication](#testing). For Smart-ID, the Estonian demo identity `40504040001`
(`PNOEE-40504040001-DEM2-Q`) signs without a phone. Smart-ID's demo accounts are documented at
[sk-eid.github.io/smart-id-documentation/test_accounts.html](https://sk-eid.github.io/smart-id-documentation/test_accounts.html),
and Mobile-ID's test numbers
[here](https://github.com/SK-EID/MID/wiki/Test-number-for-automated-testing-in-DEMO). The
accounts that answer without a phone are what make an automated end-to-end test possible — for
Mobile-ID, `+37200000766` with identity code `60001019906` signs by itself.

Signing with the ID card needs a card, a reader and the Web eID extension, so it cannot be
automated the same way.