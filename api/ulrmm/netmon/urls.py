# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.urls import path

from . import views

urlpatterns = [
    path("devices/", views.GetAddNetworkDevices.as_view()),
    path("devices/<int:pk>/", views.GetEditDeleteNetworkDevice.as_view()),
    path("devices/<int:pk>/test/", views.TestNetworkDevice.as_view()),
    path("devices/<int:pk>/supplies/", views.DeviceSupplies.as_view()),
    path("vlans/", views.GetAddVlans.as_view()),
    path("vlans/<int:pk>/", views.EditDeleteVlan.as_view()),
    path("vlans/import/", views.ImportVlans.as_view()),
    path("vlans/check/", views.CheckVlans.as_view()),
    path("vlans/agent/<str:agent_id>/", views.AgentVlan.as_view()),
]
