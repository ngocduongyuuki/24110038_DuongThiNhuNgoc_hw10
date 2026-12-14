$(document).ready(function () {
    // Only fetch /users/me when on the profile page
    if ($('#profile').length > 0) {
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
            },
            error: function (e) {
                var json = e.responseText || 'Unauthorized';
                $('#feedback').text(json);
            }
        });
    }

    // Logout handler
    $('#logout').click(function () {
        localStorage.clear();
        window.location.href = '/login';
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
