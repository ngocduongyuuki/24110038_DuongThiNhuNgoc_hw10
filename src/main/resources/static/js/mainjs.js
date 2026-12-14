$(document).ready(function () {
    function loadProfile(hasRetried) {
        $.ajax({
            type: 'GET',
            url: '/users/me',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            success: function (data) {
                $('#profile').text(data.fullName);
                $('#images').attr('src', data.images);
                $('#feedback').text('');
            },
            error: function (e) {
                if (e.status === 403) {
                    localStorage.clear();
                    window.location.href = '/login';
                    return;
                }
                if (e.status === 401 && !hasRetried) {
                    $.ajax({
                        type: 'POST',
                        url: '/auth/refresh',
                        dataType: 'json',
                        xhrFields: { withCredentials: true },
                        success: function (refreshData) {
                            localStorage.token = refreshData.token;
                            loadProfile(true);
                        },
                        error: function () {
                            localStorage.clear();
                            window.location.href = '/login';
                        }
                    });
                    return;
                }
                var json = e.responseText || 'Unauthorized';
                $('#feedback').text(json);
            }
        });
    }

    // Only fetch /users/me when on the profile page
    if ($('#profile').length > 0) {
        loadProfile(false);
    }

    // Logout current session (calls /auth/logout before clearing localStorage)
    $('#logout').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/logout',
            xhrFields: { withCredentials: true },
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });

    // Logout all sessions
    $('#logoutAll').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/logout-all',
            xhrFields: { withCredentials: true },
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });

    // Login handler
    $('#Login').click(function () {
        var email = document.getElementById('email').value;
        var password = document.getElementById('password').value;
        var basicInfo = JSON.stringify({
            email: email,
            password: password
        });
        $.ajax({
            type: 'POST',
            url: '/auth/login',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            xhrFields: { withCredentials: true },
            data: basicInfo,
            success: function (data) {
                localStorage.token = data.token;
                window.location.href = '/user/profile';
            },
            error: function (e) {
                $('#feedback').text('Login Failed');
            }
        });
    });
});
