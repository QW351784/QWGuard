import 'dart:async';
import 'dart:convert';
import 'dart:isolate';
import 'dart:io';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_acrylic/flutter_acrylic.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'ai_search.dart';
import 'api.dart';
import 'bridge.dart';
import 'desktop_monitor.dart';
import 'state.dart';
import 'i18n.dart';
import 'scan_fx.dart';
import 'theme.dart';
import 'update_util.dart';
import 'fmt.dart';
import 'personalize.dart';

part 'pages/home_page.dart';
part 'pages/hardware_page.dart';
part 'pages/clean_page.dart';
part 'pages/scan_page.dart';
part 'pages/tools_page.dart';
part 'pages/quarantine_page.dart';
part 'pages/welcome_sheet.dart';
part 'pages/settings_page.dart';

/// 全局密码验证框：设置页、隔离库、查杀页共用一个，避免每页各写一套。
Future<bool> askPasswordFor(
  BuildContext context,
  String action, {
  bool barrierDismissible = true,
}) async {
  final ctrl = TextEditingController();
  var err = '';
  final ok = await showDialog<bool>(
    context: context,
    barrierDismissible: barrierDismissible,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setS) => QDialog(
        icon: Icons.lock_rounded,
        title: '需要验证身份',
        body: '执行「$action」需要密码。${err.isEmpty ? '' : '\n$err'}',
        okText: '验证',
        cancelText: '取消',
        child: TextField(
          controller: ctrl,
          obscureText: true,
          autofocus: true,
          decoration: const InputDecoration(
            hintText: '输入密码（至少 8 位）',
            isDense: true,
          ),
        ),
        onOk: () {
          final r = Api.passwordVerify(ctrl.text);
          if (r['success'] == true) {
            Navigator.of(ctx).pop(true);
          } else {
            setS(() => err = r['message']?.toString() ?? '密码错误');
          }
        },
      ),
    ),
  );
  ctrl.dispose();
  return ok == true;
}

/// 严格模式：密码保护开着且严格模式打开时，每个敏感动作单独验一次密码。
/// 没开密码保护时直接放行（此时严格模式开关本身是灰的）。
Future<bool> strictAuth(BuildContext context, String action) async {
  if (!context.mounted) return false;
  final r = Api.securitySettings();
  final d = (r['success'] == true && r['data'] is Map)
      ? (r['data'] as Map).cast<String, dynamic>()
      : null;
  if (d == null) {
    // 配置读不到时不能直接放行，否则删掉/写坏 config.json 就能绕过严格模式。
    // 退一步只信 pwd.json：只要密码凭据还在，就按最严格处理。
    final ps = Api.passwordState();
    final hasPwd = ps['success'] == true &&
        ps['data'] is Map &&
        (ps['data'] as Map)['has_password'] == true;
    if (!hasPwd) {
      // 连密码状态都读不到，说明原生层已经异常；这时同样不放行。
      final psOk = ps['success'] == true && ps['data'] is Map;
      if (!psOk) {
        if (context.mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(content: Text('安全状态读取失败，已拒绝本次操作，请重启管家后重试')),
          );
        }
        return false;
      }
      return true;
    }
    return askPasswordFor(context, '$action（安全配置异常，已按严格模式处理）');
  }
  final active = d['pwd_enabled'] == true && d['strict_mode'] != false;
  if (!active) return true;
  return askPasswordFor(context, action);
}
