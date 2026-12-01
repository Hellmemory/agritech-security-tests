*** Settings ***
Documentation     Automated HTTP Security Tests (OWASP Top 10) for AgriTech Portal
Library           RequestsLibrary
Library           Collections
Library           String

*** Variables ***
${BASE_URL}       http://127.0.0.1:5000
${USERNAME}       farmer
${PASSWORD}       secret123
${XSS_PAYLOAD}    <script>alert('XSS_TEST')</script>

*** Test Cases ***
TC01 - Broken Access Control Check (Unauthorized Dashboard Access)
    [Documentation]    Verifies that an unauthenticated user cannot access /dashboard?id=2.
    Create Session    unauth_session    ${BASE_URL}
    ${resp}=          GET On Session    unauth_session    url=/dashboard?id=2    allow_redirects=${False}    expected_status=any
    Should Be True    ${resp.status_code} in [302, 401, 403]    msg=VULNERABILITY FOUND: Unauthorized access to dashboard allowed (Status ${resp.status_code})!

TC02 - Insecure Session Cookie Flags Check (HttpOnly and Secure)
    [Documentation]    Verifies that the session cookie sets HttpOnly and Secure flags after login.
    Create Session    auth_session    ${BASE_URL}
    ${data}=          Create Dictionary    username=${USERNAME}    password=${PASSWORD}
    ${resp}=          POST On Session    auth_session    url=/login    data=${data}    allow_redirects=${False}    expected_status=any
    ${set_cookie}=    Get From Dictionary    ${resp.headers}    Set-Cookie
    Should Contain    ${set_cookie}    HttpOnly    msg=VULNERABILITY FOUND: Session cookie is missing the HttpOnly flag!
    Should Contain    ${set_cookie}    Secure      msg=VULNERABILITY FOUND: Session cookie is missing the Secure flag!

TC03 - Reflected XSS and HTTP Security Headers Check
    [Documentation]    Verifies that XSS payload is escaped and that X-Frame-Options and CSP headers are present.
    Create Session    sec_session    ${BASE_URL}
    ${data}=          Create Dictionary    username=${USERNAME}    password=${PASSWORD}
    POST On Session   sec_session    url=/login    data=${data}    expected_status=any
    ${params}=        Create Dictionary    q=${XSS_PAYLOAD}
    ${resp}=          GET On Session    sec_session    url=/search    params=${params}    expected_status=any
    Should Not Contain    ${resp.text}    ${XSS_PAYLOAD}    msg=VULNERABILITY FOUND: Reflected XSS payload was not escaped!
    Dictionary Should Contain Key    ${resp.headers}    X-Frame-Options    msg=VULNERABILITY FOUND: X-Frame-Options header is missing (Clickjacking risk)!
    Dictionary Should Contain Key    ${resp.headers}    Content-Security-Policy    msg=VULNERABILITY FOUND: Content-Security-Policy header is missing!