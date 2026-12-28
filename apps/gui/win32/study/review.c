/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */

/* Inert layout study: a trusted, fixed UTF-8 fixture is linked as RCDATA.
 * No deployment dependencies or message loop in the unattended test path. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>
#include <wchar.h>
#include "resource.h"

static INT_PTR CALLBACK dialog_proc(HWND window, UINT message,
                                    WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (message == WM_COMMAND && LOWORD(wp) == IDCANCEL) {
        DestroyWindow(window);
        return TRUE;
    }
    if (message == WM_CLOSE) {
        DestroyWindow(window);
        return TRUE;
    }
    if (message == WM_DESTROY)
        PostQuitMessage(0);
    return FALSE;
}

static int bind_and_check(HWND dialog, HINSTANCE module)
{
    HRSRC resource = FindResourceW(module, MAKEINTRESOURCEW(IDR_TEXT),
                                    MAKEINTRESOURCEW(10)); /* RT_RCDATA */
    HGLOBAL loaded;
    const char *bytes;
    DWORD length;
    int chars, capacity, i, n = 0, ok = 0;
    WCHAR *text, *copy;
    HWND details = GetDlgItem(dialog, IDC_DETAILS);
    if (!resource || !details || !GetDlgItem(dialog, IDC_HEADING) ||
        !GetDlgItem(dialog, IDC_NOTICE) || !GetDlgItem(dialog, IDCANCEL))
        return 0;
    length = SizeofResource(module, resource);
    /* A fixture test budget, not a product or user content limit. */
    if (!length || length > 8192)
        return 0;
    loaded = LoadResource(module, resource);
    if (!loaded)
        return 0;
    bytes = (const char *)LockResource(loaded);
    if (!bytes)
        return 0;
    capacity = (int)length * 2 + 1;
    text = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)capacity * sizeof(WCHAR));
    copy = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)capacity * sizeof(WCHAR));
    if (text && copy) {
        chars = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes,
                                    (int)length, copy, capacity);
        for (i = 0; i < chars; ++i) {
            if (!copy[i])
                break;
            if (copy[i] == L'\n' && (!n || text[n - 1] != L'\r'))
                text[n++] = L'\r';
            text[n++] = copy[i];
        }
        text[n] = 0;
        ok = i == chars && n > 0 && SetWindowTextW(details, text) &&
             GetWindowTextW(details, copy, capacity) == n &&
             wcscmp(text, copy) == 0 &&
             (GetWindowLongW(details, GWL_STYLE) & ES_READONLY) != 0;
    }
    if (copy)
        HeapFree(GetProcessHeap(), 0, copy);
    if (text)
        HeapFree(GetProcessHeap(), 0, text);
    return ok;
}

int main(int argc, char **argv)
{
    HINSTANCE module = GetModuleHandleW(NULL);
    HWND dialog = CreateDialogParamW(module, MAKEINTRESOURCEW(IDD_REVIEW),
                                     NULL, dialog_proc, 0);
    MSG msg;
    BOOL result;
    if (!dialog)
        return 1;
    if (!bind_and_check(dialog, module)) {
        DestroyWindow(dialog);
        return 2;
    }
    if (argc == 2 && strcmp(argv[1], "--show") == 0) {
        ShowWindow(dialog, SW_SHOW);
        while ((result = GetMessageW(&msg, NULL, 0, 0)) > 0) {
            if (!IsDialogMessageW(dialog, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        return result < 0 ? 3 : 0;
    }
    DestroyWindow(dialog);
    return argc == 1 ? 0 : 4;
}
