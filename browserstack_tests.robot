*** Settings ***
Documentation     Cross-platform Mobile Security Tests via BrowserStack (AgriTech)
Library           SeleniumLibrary
Suite Setup       Open Mobile Browser On BrowserStack
Suite Teardown    Close All Browsers

*** Variables ***
${BS_USER}        oleksandrbabii_OanjIG
${BS_KEY}         aapbetzfzuahKVtV3ZR8ы
${BASE_URL}       http://bs-local.com:5000
${USERNAME}       farmer
${PASSWORD}       secret123

*** Keywords ***
Open Mobile Browser On BrowserStack
    # Configure BrowserStack real mobile device and local tunnel
    ${bstack_options}=    Create Dictionary
    ...    deviceName=Samsung Galaxy S23
    ...    osVersion=13.0
    ...    local=${True}
    ...    projectName=AgriTech Security Exam
    ...    buildName=Mobile Security Test (Android Chrome)
    ${options}=    Evaluate    sys.modules['selenium.webdriver'].ChromeOptions()    sys, selenium.webdriver
    Call Method    ${options}    set_capability    bstack:options    ${bstack_options}
    ${remote_url}=    Set Variable    https://${BS_USER}:${BS_KEY}@hub-cloud.browserstack.com/wd/hub
    Open Browser    ${BASE_URL}/dashboard?id=2    browser=Chrome    remote_url=${remote_url}    options=${options}

*** Test Cases ***
TC01 - Mobile Broken Access Control (IDOR)
    [Documentation]    Verifies that an unauthorized mobile user cannot view another customer's farm data.
    Page Should Not Contain    Hemmelig Kunde #2

TC02 - Mobile Insecure Session Cookie (HttpOnly via JS)
    [Documentation]    Logs in and verifies that JavaScript in the mobile browser cannot read the session cookie.
    Go To    ${BASE_URL}/login
    Input Text    name=username    ${USERNAME}
    Input Text    name=password    ${PASSWORD}
    Submit Form
    Wait Until Page Contains    Sektion A    timeout=15s
    ${cookies_js}=    Execute Javascript    return document.cookie;
    Should Not Contain    ${cookies_js}    farm_session    msg=VULNERABILITY FOUND: farm_session is readable via JavaScript (missing HttpOnly)!

TC03 - Mobile Reflected XSS Execution Check
    [Documentation]    Verifies that an injected XSS script does not execute in the mobile browser on /search.
    Go To    ${BASE_URL}/search?q=<script>alert('XSS_TEST')</script>
    Alert Should Not Be Present    action=ACCEPT    timeout=3s